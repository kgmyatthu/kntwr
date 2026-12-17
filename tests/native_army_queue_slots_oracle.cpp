// Real 581AE0/581200 twin runs on the authenticated image from the solver oracle.
#define main ExistingChainOracleMain
#include "native_army_solver_chain_oracle.cpp"
#undef main
#include "army/native_army_queue_slots.h"
#include "army/native_unit_update_phases.h"
#include "worker/native_worker_dispatch.h"

extern "C" {
U __stdcall ntw_pool_init(ntw_pool*, const ntw_pool_config*);
U __stdcall ntw_pool_shutdown(ntw_pool*);
void __stdcall ntw_pool_dispatch(U, U, U, void*);
U __stdcall ntw_pool_worker_start(void*);
}

namespace {
namespace qs = kntwr_army_queue_slots;
namespace phases = kntwr_unit_phases;
void Check(bool ok, const char* message) {
    if (!ok) { std::fprintf(stderr, "FAIL: %s\n", message); std::exit(1); }
}
// Record the slot bytes at the original free. Poison padding and any unwritten
// tail so a whole-block comparison also checks the generator's write footprint.
std::vector<uint8_t> generated;
void* __cdecl TrackAlloc(size_t size, void* context) {
    void* p = HostAlloc(size, context);
    if (size == 36 * g_genM) {
        g_genBlock = p;
        std::memset(p, 0xDD, size);
    }
    return p;
}
void __cdecl TrackFree(void* p) {
    if (p == g_genBlock) {
        auto* data = static_cast<uint8_t*>(p);
        generated.assign(data, data + 36 * g_genM);
    }
    HostFree(p);
}
struct Fixture {
    Mock m;
    uint8_t node[0xB0]{}, path[0x60]{}, height[0x28]{};
    U world[0xB8/4]{}, map[2]{}, link[4]{}, terrain[0xA0/4]{};
    float samples[2*16*16]{};
    U formation;
    void Init(U n, bool stock) {
        Build(HandCase("r2", std::vector<uint8_t>(n, kNormal), 0, 0, -1, stock), m);
        formation = Addr(m.formation);
        Put<U>(m.formation, 0, NativeAddress(0x13211D8));
        Put<U>(m.formation, 0x14, n);
        Put<U>(m.formation, 0x420, Addr(m.cmdObj));
        Put<U>(m.formation, 0x460, 1);
        Put<U>(m.unit, 0xAB0, 1);
        Put<U>(m.unit, 0xAB4, Addr(&formation));
        Put<U>(m.unit, 0x27C, 1); // force selection to advance before projecting
        Put<U>(m.cmdObj, 0, NativeAddress(0x1325470));
        Put<U>(m.cmdObj, 0x14, Addr(m.tickObj));
        Put<U>(m.cmdObj, 0x18, Addr(path));
        Put<float>(m.cmdObj, 0x2C, 10000); // no periodic cache update
        Put<U>(m.cmdObj, 0x34, Addr(node));
        Put<U>(path, 0x34, Addr(m.unit));
        Put<float>(path, 0x54, 72);
        Put<U>(node, 0, Addr(path));
        Put<U>(node, 0x24, Addr(world));
        Put<float>(node, 0x1C, 120);
        Put<float>(node, 0x68, 1);
        Put<float>(node, 0x78, 120);
        Put<float>(node, 0x84, 120);
        Put<float>(node, 0x94, 1);
        for (U off : {8u, 12u, 16u, 20u}) Put<float>(m.layout, off, 1);
        world[0xB4/4] = Addr(map); map[0] = Addr(link); link[2] = Addr(terrain); terrain[0x9C/4] = Addr(height);
        Put<U>(height, 0, Addr(samples));
        Put<U>(height, 4, 256); Put<U>(height, 8, 4); Put<U>(height, 12, 16);
        Put<U>(height, 16, 8); Put<U>(height, 20, 15);
        Put<float>(height, 28, 64); Put<float>(height, 32, 8); Put<float>(height, 36, 0.125f);
        for (U i = 0; i < 256; ++i) samples[2*i] = (i % 17) * 0.17f;
    }
    void Forced() {
        using BuildPath = U (__thiscall*)(void*, void*, U);
        const U container = reinterpret_cast<BuildPath>(NativeAddress(0x7F2D70))(path, m.cmdObj + 0x34, 0);
        Put<U>(m.cmdObj, 0, NativeAddress(0x13239F0));
        Put<U>(m.cmdObj, 0x18, container);
        Put<float>(m.cmdObj, 0x1C, 72);
        Put<U>(m.cmdObj, 0x24, Addr(m.unit));
        Put<uint8_t>(m.formation, 0x278C, 1);
    }
    void Run(U entry, DumpResult& result) {
        ResetList();
        g_genM = m.n;
        g_genBlock = nullptr;
        generated.clear();
        const U csr = _mm_getcsr() & ~0x3Fu, cw = qs::Control();
        s_argCount = 0; s_F = Addr(m.cmdObj); s_fn = entry;
        ChainStub();
        result.ebx = s_ebx; result.edi = s_edi; result.esi = s_esi; result.ebp = s_ebp;
        result.espDelta = s_espBefore - s_espAfter;
        result.csr = (_mm_getcsr() & ~0x3Fu) ^ csr; result.cw = qs::Control() ^ cw;
        Check(generated.size() == 36 * m.n && Get<U>(m.formation, 0x520) == m.n, "full slot generation and assignment");
        // These two fixture-owned pointers aren't among Capture's normalized regions.
        Put<U>(m.formation, 0x420, 0);
        Put<U>(m.unit, 0xAB4, 0);
        Capture(m, result);
        result.hashes.emplace_back("command progress", Get<U>(m.cmdObj, 0xC));
        result.hashes.emplace_back("cursor", Get<U>(m.cmdObj, 0x38));
        if (Get<U>(m.cmdObj, 0) == NativeAddress(0x13239F0)) {
            void* container = Get<void*>(m.cmdObj, 0x18);
            reinterpret_cast<void (__thiscall*)(void*)>(NativeAddress(0x623BD0))(container);
            HostFree(container);
        }
    }
};
void Stage(U workers, bool timed) {
    alignas(NTW_POOL_ALIGN) ntw_pool pool{};
    ntw_pool_config cfg{NTW_POOL_ABI, workers, 0, {
        reinterpret_cast<U>(&CreateEventW), reinterpret_cast<U>(&CloseHandle),
        reinterpret_cast<U>(&SetEvent), reinterpret_cast<U>(&WaitForSingleObject),
        reinterpret_cast<U>(&CreateThread), reinterpret_cast<U>(&ntw_pool_worker_start)}};
    Check(ntw_pool_init(&pool, &cfg) == NTW_POOL_OK, "pool start");
    Check(qs::Start(g_delta, true, g_clones.entries[KNTWR_CLONE_SOLVER_57AFC0]), "queue workspace");
    Check(phases::Start(NativeAddress(0x581F30), g_delta, g_clones.entries[KNTWR_CLONE_SOLVER_581AE0],
                        timed, &qs::Generate, reinterpret_cast<U>(&qs::Forced)) != 0, "private routes");
    U army[0x1B0/4]{}, units[6]{};
    Fixture live[6];
    constexpr U sizes[] = {760, 96, 77, 92, 16, 80};
    for (U i = 0; i < 6; ++i) {
        live[i].Init(sizes[i], i % 2 != 0);
        units[i] = Addr(live[i].m.unit);
    }
    live[4].Forced();
    army[0xF0/4] = 3; army[0xF4/4] = Addr(units);
    army[0x1A4/4] = 3; army[0x1A8/4] = Addr(units+3);
    qs::Begin(Addr(army), &ntw_pool_dispatch, Addr(&pool));
    Check(qs::count == 5, "five projections across both unit lists");
    for (U i = 0; i < 5; ++i) {
        Fixture stock;
        stock.Init(sizes[i], i % 2 != 0);
        if (i == 4) stock.Forced();
        for (Fixture* f : {&stock, &live[i]}) {
            if (i == 2) Put<float>(f->m.men[1], 0x48, 7.25f);
            if (i == 3) Put<float>(f->m.layout, 8, 1.75f);
        }
        DumpResult a, b;
        stock.Run(NativeAddress(i == 4 ? 0x581200 : 0x581AE0), a);
        const auto expected = generated;
        qs::command = Addr(live[i].m.cmdObj);
        live[i].Run(i == 4 ? Addr(phases::code + phases::relayoutOffset) :
                    timed ? reinterpret_cast<U>(&phases::R2) : Addr(phases::code + phases::r2Offset), b);
        Check(generated == expected, "native slot bytes including terrain, gaps and padding");
        const auto why = Diff(a, b);
        Check(why.empty(), why.c_str());
    }
    qs::End();
    U w[qs::Words]; qs::Snapshot(w);
    std::printf("workers=%u timed=%u precomputed=%u consumed=%u mismatched=%u unused=%u fallback=%u forced=%u/%u\n",
        workers, timed, w[0], w[1], w[2], w[3], w[4], w[5], w[6]);
    Check(w[qs::Precomputed] == 5 && w[qs::Consumed] == 2 && w[qs::Mismatched] == 2 &&
          w[qs::Unused] == 1 && w[qs::Fallbacks] == 2 && w[qs::ForcedUses] == 1 && !w[qs::ForcedFallbacks],
          "worker consume and forced memo paths");
    if (timed) {
        for (auto phase : {KNTWR_FORM_PHASE_r2_generate, KNTWR_FORM_PHASE_r2_assign, KNTWR_FORM_PHASE_r2_path,
                           KNTWR_FORM_PHASE_r2_distance, KNTWR_FORM_PHASE_r2_rebuild, KNTWR_FORM_PHASE_r2_free,
                           KNTWR_FORM_PHASE_r2_finished, KNTWR_FORM_PHASE_r2_other})
            Check(phases::totals[phase].calls == 4, "one phase per real R2 command");
        Check(phases::totals[KNTWR_FORM_PHASE_queue_relayout_forced].calls == 1, "one forced assignment");
    }
    phases::Stop(); qs::Stop();
    Check(ntw_pool_shutdown(&pool) == NTW_POOL_OK, "pool stop");
}
}
int main(int argc, char** argv) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    std::vector<uint8_t> file, table;
    Check(argc == 3 && ReadAll(argv[1], file) && ReadAll(argv[2], table) &&
          Sha256(file.data(), file.size()) == kImageSha && Sha256(table.data(), table.size()) == kTableSha &&
          MapImage(file, table), "pinned image and angle table");
    PatchJump(0xFF7F20, reinterpret_cast<const void*>(&TrackAlloc));
    PatchJump(0xFF7EF0, reinterpret_cast<const void*>(&TrackFree));
    SetUnitPredicate(0);
    Check(as::Start(CommandBinding(as::ModeMemo, false)), "solver start");
    for (U workers : {1u, 3u}) for (bool timed : {false, true}) Stage(workers, timed);
    Check(as::Stop(), "solver stop");
    return 0;
}
