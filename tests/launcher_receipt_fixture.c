/* Exercise the private receipt writer without starting the launcher or a game. */
#define wmain launcher_wmain
#include "../launcher/main.c"
#undef wmain

/* Exercise the same config that goes to the runtime, without needing a game image. */
static int check_config(void)
{
    const uint32_t mask = KNTWR_ALL | KNTWR_SOLDIER_TAIL | KNTWR_CAVALRY_ORBIT | KNTWR_CLOTH_STREAM_REUSE |
                          KNTWR_EFFECT_ERASE | KNTWR_IMPOSTOR_STREAM_REUSE | KNTWR_ACTOR_FRAME |
                          KNTWR_EFFECT_COMPACT | KNTWR_FAR_CULL;
    const uint32_t va = KNTWR_ARMY_SOLVER_MEMO | KNTWR_ALLOC_FIX | KNTWR_ARENA_RELEASE | KNTWR_MOUNTED_OFFICER;
    const uint32_t army = KNTWR_ARMY_QUEUE_PACK | KNTWR_ARMY_QUEUE_SLOTS;
    const kntwr_config *c = &g_run.cfg;
    Options *o = &g_run.opt;
#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "config: %s\n", #expr); return 1; } } while (0)
#define PARSE(...) do { wchar_t *args[] = {L"kntwr", __VA_ARGS__}; \
    CHECK(parse_args((int)_countof(args), args, o) == 0); configure_runtime(&g_run); } while (0)
    wchar_t *plain[] = {L"kntwr"};
    CHECK(parse_args(1, plain, o) == 0);
    configure_runtime(&g_run);
    CHECK(o->steam && !o->focus && !o->allow_concurrent && !o->validate_only && !o->no_launch && !o->setup);
    CHECK(c->enabled_mask == mask && c->workers == 8 && c->profile_site == 0);
    CHECK(c->gameplay_flags == (KNTWR_DRAG_LADDER | KNTWR_LARGE_BATTLE));
    CHECK(c->va_watch_flags == va && c->army_solver_flags == army && c->scheduling_flags == KNTWR_ARMY_SAMPLES);
    CHECK(c->ai_ctrl_flags == (KNTWR_AI_CTRL_HISTOGRAM | KNTWR_AI_CTRL_GEOMETRY |
                               KNTWR_AI_CLAIM_ONCE | KNTWR_AI_TARGET_CULL));
    CHECK(c->ai_prepass_flags == (KNTWR_AI_POLY | KNTWR_AI_RECORD_TEST) && !c->ai_deferred && !c->brain_flags);
    CHECK(c->collide_flags == KNTWR_COLLIDE_CONTACT_WORKERS && !c->collide_lod_m);
    CHECK(c->loco_flags == (KNTWR_LOCO_CLONE | KNTWR_LOCO_PARALLEL | KNTWR_LOCO_OWNED_SERVICES | KNTWR_LOCO_QUIET |
                            KNTWR_LOCO_GRID | KNTWR_LOCO_GRID_INCREMENTAL | KNTWR_LOCO_CW_WORKERS));

    CHECK(!attribution_enabled(&g_run));
    CHECK(SetEnvironmentVariableW(L"KNTWR_MEMORY_TRACE", L"01"));
    PARSE(L"--receipt", L"run.json");
    CHECK(!attribution_enabled(&g_run) && !overlay_requested(&g_run));
    CHECK(SetEnvironmentVariableW(L"KNTWR_MEMORY_TRACE", L"1"));
    CHECK(overlay_requested(&g_run) && !attribution_enabled(&g_run));
    CHECK(SetEnvironmentVariableW(L"KNTWR_MEMORY_TRACE", L"0"));
    PARSE(L"--va-watch");
    CHECK(overlay_requested(&g_run) && !attribution_enabled(&g_run));
    PARSE(L"--attribution");
    CHECK(attribution_enabled(&g_run) && overlay_requested(&g_run) && c->enabled_mask == mask);
    PARSE(L"--tick-log", L"ticks.bin");
    CHECK(attribution_enabled(&g_run) && c->enabled_mask == mask);
    PARSE(L"--profile");
    CHECK(attribution_enabled(&g_run) && c->enabled_mask == (mask | KNTWR_PROFILE));
    PARSE(L"--crash-dumps");
    CHECK(c->gameplay_flags == (KNTWR_DRAG_LADDER | KNTWR_LARGE_BATTLE | KNTWR_CRASH_DUMPS));
    PARSE(L"--setup");
    CHECK(o->setup);
    PARSE(L"--check", L"--no-launch", L"--no-steam", L"--focus", L"--allow-concurrent", L"--no-console",
          L"--game", L"game dir", L"--replay", L"test.replay", L"--workers", L"1", L"--inject-timeout=5",
          L"--profile-site=0", L"--observe-seconds=0");
    CHECK(o->validate_only && o->no_launch && !o->steam && o->focus && o->allow_concurrent);
    CHECK(!wcscmp(o->game, L"game dir") && !wcscmp(o->replay, L"test.replay"));
    CHECK(c->workers == 1 && o->inject_timeout_s == 5 && !o->observe_s && c->profile_site == 1 && c->enabled_mask == mask);
    PARSE(L"--workers=16", L"--observe-seconds", L"604800", L"--exit-game-after-observe", L"--inject-timeout", L"3600",
          L"--profile-site", L"105", L"--timer-stream", L"dir\\timers.ntt9", L"--sample-ring", L"dir/samples.nts1",
          L"--receipt", L"run.json", L"--profile", L"--unit-order-trace", L"--va-watch", L"--tick-log", L"ticks.bin");
    CHECK(c->workers == 16 && o->observe_s == 604800 && o->exit_game_after_observe && o->inject_timeout_s == 3600);
    CHECK(c->profile_site == KNTWR_PROFILE_SITE_COUNT && c->enabled_mask == (mask | KNTWR_PROFILE));
    CHECK(c->scheduling_flags == (KNTWR_ARMY_SAMPLES | KNTWR_ATTRIBUTION | KNTWR_TIMER_STREAM | KNTWR_SAMPLE_STREAM));
    CHECK(c->army_solver_flags == (army | KNTWR_UNIT_ORDER_TRACE) && c->va_watch_flags == (va | KNTWR_VA_WATCH));
    CHECK(!wcscmp(o->tick_log, L"ticks.bin") && !wcscmp(o->receipt, L"run.json"));
    PARSE(L"--tick-digest", L"--receipt=run.json");
    CHECK(o->tick_digest && !o->tick_digest_end && !o->digest_sites);
    PARSE(L"--tick-digest=end", L"--receipt=run.json");
    CHECK(o->tick_digest && o->tick_digest_end && !o->digest_sites);
    PARSE(L"--tick-digest=sites:2600", L"--receipt=run.json");
    CHECK(o->tick_digest && o->tick_digest_end && o->digest_sites == 2600);
    PARSE(L"--render-diagnostics");
    CHECK(c->enabled_mask == (mask & ~KNTWR_IMPOSTOR_STREAM_REUSE));
    CHECK(c->scheduling_flags == (KNTWR_ARMY_SAMPLES | KNTWR_RENDER_DIAGNOSTICS));
    CHECK(SetEnvironmentVariableW(L"KNTWR_FRAME_PHASES", L"1"));
    PARSE(L"--check");
    CHECK(c->enabled_mask == (mask & ~KNTWR_IMPOSTOR_STREAM_REUSE) && c->scheduling_flags == KNTWR_ARMY_SAMPLES);
    CHECK(SetEnvironmentVariableW(L"KNTWR_FRAME_PHASES", L"0"));
    CHECK(SetEnvironmentVariableW(L"KNTWR_EFFECT_ELIGIBILITY_TRACE", L"1"));
    PARSE(L"--check");
    CHECK(c->enabled_mask == (mask & ~KNTWR_EFFECT_COMPACT));
#undef PARSE
#undef CHECK
    return 0;
}

static int gate_fixture(const wchar_t *exe, const wchar_t *marker, DWORD timeout_ms, BOOL deny_resume)
{
    STARTUPINFOW si = {0};
    PROCESS_INFORMATION pi;
    wchar_t cmd[32768], trace_path[MEMORY_TRACE_PATH_CAP];
    DWORD code;
    si.cb = sizeof si;
    if (_snwprintf_s(cmd, _countof(cmd), _TRUNCATE, L"\"%ls\" mark \"%ls\"", exe, marker) < 0 ||
        !CreateProcessW(exe, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) return 2;
    if (!memory_trace_gate(&pi, timeout_ms, trace_path)) {
        launch_abort(&pi);
        return 3;
    }
    if (deny_resume) {
        HANDLE restricted;
        if (!DuplicateHandle(GetCurrentProcess(), pi.hThread, GetCurrentProcess(), &restricted, SYNCHRONIZE, FALSE, 0)) {
            launch_abort(&pi);
            return 2;
        }
        CloseHandle(pi.hThread);
        pi.hThread = restricted;
    }
    if (!resume_game_thread(&pi, trace_path) || WaitForSingleObject(pi.hProcess, 3000) != WAIT_OBJECT_0 ||
        !GetExitCodeProcess(pi.hProcess, &code)) {
        launch_abort(&pi);
        return 4;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code == 0 ? 0 : 5;
}

int wmain(int argc, wchar_t **argv)
{
    static kntwr_trace_storage copy;
    Options *o = &g_run.opt;
    if (!SetEnvironmentVariableW(L"KNTWR_FRAME_PHASES", L"0")) return 1;
    if (!SetEnvironmentVariableW(L"KNTWR_EFFECT_ELIGIBILITY_TRACE", L"0")) return 1;
    if (argc == 4 && !wcscmp(argv[1], L"gate"))
        return gate_fixture(argv[0], argv[2], wcstoul(argv[3], NULL, 10), FALSE);
    if (argc == 4 && !wcscmp(argv[1], L"deny-resume"))
        return gate_fixture(argv[0], argv[2], wcstoul(argv[3], NULL, 10), TRUE);
    if (argc == 3 && !wcscmp(argv[1], L"mark")) {
        HANDLE marker = CreateFileW(argv[2], GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        return marker != INVALID_HANDLE_VALUE && CloseHandle(marker) ? 0 : 1;
    }
    if (argc == 2 && !wcscmp(argv[1], L"config")) return check_config();
    if (argc != 3 && argc != 4) return 1;

    /* Synthetic partial installs still need accurate per-feature receipts. */
    const uint32_t masks[] = {KNTWR_EFFECT_ERASE, KNTWR_EFFECT_COMPACT, KNTWR_IMPOSTOR_STREAM_REUSE};
    const wchar_t *suffixes[] = {L"solo", L"compact", L"reuse"};
    for (size_t i = 0; i < _countof(masks); ++i) {
        o->mask = masks[i];
        configure_runtime(&g_run);
        if (swprintf_s(o->receipt, _countof(o->receipt), L"%ls.%ls", argv[1], suffixes[i]) < 0 ||
            !write_receipt(&g_run, 0)) return 1;
    }
    g_run.have_status = TRUE;
    {
        wchar_t path[MAXP];
        wchar_t *args[] = {L"kntwr", L"--receipt", path};
        uint32_t *poly = g_run.last.ai_prepass_words, *record = poly + KNTWR_AI_POLY_WORDS;
        poly[0] = record[0] = 1;
        poly[1] = record[1] = 2;
        poly[2] = record[4] = 10;
        poly[3] = record[5] = 9;
        poly[25] = record[10] = 1;
        if (swprintf_s(path, _countof(path), L"%ls.plain", argv[1]) < 0 ||
            parse_args((int)_countof(args), args, o)) return 1;
        configure_runtime(&g_run);
        g_hout = GetStdHandle(STD_OUTPUT_HANDLE);
        print_module_words(&g_run);
        if (!write_receipt(&g_run, 0)) return 1;
    }
    for (int i = 1; i <= 2; ++i) {
        wchar_t log_path[MAXP];
        wchar_t *args[] = {L"kntwr", L"--receipt", argv[i], L"--tick-log", log_path,
                           L"--render-diagnostics", L"--unit-order-trace", L"--crash-dumps"};
        if (swprintf_s(log_path, _countof(log_path), L"%ls.bin", argv[i]) < 0 ||
            parse_args(i == 1 ? 5 : (int)_countof(args), args, o)) return 1;
        configure_runtime(&g_run);
        if (i == 1) {
            g_run.last.soldier_node_words[0] = 21;
            g_run.last.soldier_node_words[2] = 5;
            const uint64_t worker[] = {(1ULL << 32) + 17, 4, 32, 2};
            memcpy(g_run.last.soldier_watcher_words + KNTWR_SOLDIER_WORKER_BASE, worker, sizeof(worker));
            uint32_t *two = g_run.last.soldier_tail_words + KNTWR_SOLDIER_TAIL_MODE_WORDS;
            LARGE_INTEGER frequency;
            if (!QueryPerformanceFrequency(&frequency)) return 1;
            const uint64_t hz = frequency.QuadPart;
            uint32_t *linked = g_run.last.soldier_watcher_words + KNTWR_SOLDIER_LINKED_BASE;
            for (unsigned j = 0; j < 3*KNTWR_LINKED_COUNT; ++j) {
                linked[2*j] = j;
                linked[2*j + 1] = 1;
            }
            uint32_t *after = g_run.last.soldier_watcher_words + KNTWR_SOLDIER_AFTER_SEARCH_BASE;
            after[0] = 13; after[2] = 7;
            for (unsigned j = 0; j < KNTWR_AFTER_COUNT; ++j) {
                const uint64_t part[] = {j + 1, hz*(j + 2), (1ULL << 32) + j};
                memcpy(after + 4 + 6*j, part, sizeof(part));
            }
            uint32_t *commit = g_run.last.soldier_watcher_words + KNTWR_SOLDIER_COMMIT_BASE;
            commit[2*KNTWR_COMMIT_dead] = 4;
            commit[2*KNTWR_COMMIT_approach_uses+1] = 1;
            const uint64_t transaction = 3*hz;
            memcpy(commit + 2*KNTWR_COMMIT_linked_transaction_us, &transaction, sizeof(transaction));
            memcpy(commit + 2*KNTWR_COMMIT_roster_us, &transaction, sizeof(transaction));
            commit[2*KNTWR_COMMIT_roster_members+1] = 1;
            commit[2*KNTWR_COMMIT_reissue_workers+1] = 2;
            commit[2*KNTWR_COMMIT_reissue_edges+1] = 1;
            commit[2*KNTWR_COMMIT_control_route] = 12;
            commit[2*KNTWR_COMMIT_node_other_va] = 0x1333ea4;
            memcpy(commit + 2*KNTWR_COMMIT_class_us, &transaction, sizeof(transaction));
            memcpy(commit + 2*KNTWR_COMMIT_class_other_us, &transaction, sizeof(transaction));
            const uint64_t phase[] = {2, 10*hz, 2049, hz, 2*hz, 3*hz, 4*hz};
            memcpy(two, phase, sizeof(phase));
            uint32_t *heavy = g_run.last.soldier_heavy_words;
            const uint64_t slow[] = {1, 777, 4*hz};
            memcpy(heavy, slow, sizeof(slow));
            heavy[KNTWR_SOLDIER_HEAVY_REJECT_BASE + 2*KNTWR_TAIL_inactive] = 3;
            const uint64_t slow_sample[] = {2, 3*hz}, fast_sample[] = {1, hz};
            memcpy(heavy + KNTWR_SOLDIER_HEAVY_SERIAL_BASE + 4*KNTWR_TAIL_inactive, slow_sample, sizeof(slow_sample));
            memcpy(heavy + KNTWR_SOLDIER_LIGHT_SERIAL_BASE + 4*KNTWR_TAIL_watcher_begin, fast_sample, sizeof(fast_sample));
            uint32_t *rejected = g_run.last.soldier_tail_words + KNTWR_SOLDIER_TAIL_REJECT_BASE;
            for (unsigned j = 0; j < KNTWR_SOLDIER_TAIL_BASE_REASONS; ++j) rejected[2*j] = j + 1;
            heavy[KNTWR_SOLDIER_EXTRA_REJECT_BASE] = 33;
            for (unsigned j = KNTWR_SOLDIER_HEAVY_REASONS; j < KNTWR_TAIL_REASON_COUNT; ++j) {
                const uint64_t watcher[] = {(1ULL << 32) + j, j - 30, j, hz * j, j + 1, hz * (j + 1)};
                memcpy(g_run.last.soldier_watcher_words + KNTWR_SOLDIER_WATCHER_STRIDE*(j - KNTWR_SOLDIER_HEAVY_REASONS),
                       watcher, sizeof(watcher));
            }
            rejected[2*KNTWR_TAIL_idle_rng + 1] = 1;
            rejected[2*KNTWR_TAIL_driver_setup + 1] = 2;
            rejected[2*KNTWR_TAIL_node_1347270 + 1] = 3;
            rejected[2*KNTWR_TAIL_path_gather + 1] = 4;
        }
        /* Two new slots straddle the end of the ring. Clocks must stay paired with the correct tick. */
        copy.trace.entries = KNTWR_TRACE_ENTRIES;
        copy.trace.head = 1;
        copy.trace.written = KNTWR_TRACE_ENTRIES + 1;
        copy.trace.ring[KNTWR_TRACE_ENTRIES - 1].tick = 88;
        copy.trace.ring[0].tick = 89;
        g_run.tick_log.written = KNTWR_TRACE_ENTRIES - 1;
        copy.clock_thread = (kntwr_clock_thread){7, 1, 32, -1, 0};
        for (uint32_t j = 0; j < 2; ++j) {
            const uint32_t slot = j ? 0 : KNTWR_TRACE_ENTRIES - 1;
            copy.trace.ring[slot].thread_id = 7 + j;
            copy.trace.ring[slot].flags = 3;
            copy.trace.ring[slot].duration_us = j ? 150000 : 100000;
            copy.trace.ring[slot].site_us[18] = 22000;
            copy.trace.ring[slot].site_calls[18] = 4;
            copy.clocks[slot].valid = KNTWR_CLOCK_CYCLES | KNTWR_CLOCK_FAULTS;
            copy.clocks[slot].cycles = j ? 225000000 : 250000000;
            copy.clocks[slot].faults = j ? 12 : 0;
            copy.clocks[slot].stage_cycles[KNTWR_CLOCK_SITE_18] = 14000000;
            copy.clocks[slot].avoidance_us = 9700;
            copy.clocks[slot].stage_cycles[KNTWR_CLOCK_AVOIDANCE] = 9000000;
        }
        append_tick_log(&g_run, &copy);
        for (uint32_t j = 0; j < KNTWR_ARMY_SAMPLE_WORDS; ++j) g_run.last.army_sample_words[j] = j + 1;
        for (uint32_t j = 0; j < KNTWR_ARMY_TAIL_WORDS; ++j) g_run.last.army_tail_words[j] = j + 1;
        for (uint32_t j = 0; j < KNTWR_ARMY_PROJECTION_WORDS; ++j) g_run.last.army_projection_words[j] = j + 1;
        g_run.last.army_corridor_words[0] = 155;
        g_run.last.army_corridor_words[1] = 4;
        for (uint32_t j=0;j<25;++j) g_run.last.army_cost_words[j]=j+1;
        for (uint32_t j=0;j<KNTWR_ARMY_COST_STRIDE;++j)
            g_run.last.army_cost_words[KNTWR_ARMY_COST_BASE+j]=200+j;
        g_run.last.army_settled_words[1]=7;
        g_run.last.army_settled_words[5]=13;
        for (uint32_t j=0;j<KNTWR_ARMY_ISSUE_WORDS;++j) g_run.last.army_issue_words[j]=100-j;
        for (uint32_t j=0;j<KNTWR_ARMY_DESTINATION_WORDS;++j) g_run.last.army_destination_words[j]=50-j;
        for (uint32_t j=0;j<KNTWR_ARMY_RING_WORDS;++j) g_run.last.army_ring_words[j]=45-j;
        for (uint32_t j=0;j<KNTWR_ARMY_FAR_BASE;++j) g_run.last.army_far_words[j]=35-j;
        const uint32_t forced[]={200,5,1,3,3,2};
        memcpy(g_run.last.army_far_words+KNTWR_ARMY_FAR_BASE,forced,sizeof forced);
        const uint32_t lazy[]={5,4,3,7,4,2,1,1,200,1,2,3,4,5,6};
        memcpy(g_run.last.army_lazy_words,lazy,sizeof lazy);
        for (uint32_t j=0;j<KNTWR_ARMY_BURST_WORDS;++j) g_run.last.army_burst_words[j]=20-j;
        for (uint32_t j=0;j<KNTWR_ARMY_GENERATION_WORDS;++j) g_run.last.army_generation_words[j]=22-j;
        for (uint32_t j=0;j<KNTWR_ARMY_OBJECTIVE_WORDS;++j) g_run.last.army_objective_words[j]=12+j;
        for (uint32_t j=0;j<KNTWR_ARMY_POLICY_WORDS;++j) g_run.last.army_policy_words[j]=100+j;
        const uint32_t compact[]={97,3,85,4,1,96,2,1,87};
        memcpy(g_run.last.army_compact_words,compact,sizeof compact);
        const uint32_t claims[]={200,9,7,408,3,45,1,70,3,4,0x00C38200};
        memcpy(g_run.last.army_settled_words+KNTWR_ARMY_SETTLED_BASE,claims,sizeof claims);
        if (!write_tick_log(&g_run)) return 1;
        if (i == 1) {
            for (uint32_t j = 0; j < 3; ++j) g_run.last.ai_ctrl_score_words[j] = j + 1;
        } else ZeroMemory(g_run.last.ai_ctrl_score_words, sizeof(g_run.last.ai_ctrl_score_words));
        if (i == 2 && argc == 4) {
            FILE *file = NULL;
            if (_wfopen_s(&file, argv[3], L"rb")) return 1;
            size_t rows = fread(&g_run.last, sizeof(g_run.last), 1, file);
            if (fclose(file) || rows != 1 || g_run.last.size != sizeof(g_run.last) || g_run.last.abi != KNTWR_ABI) return 1;
        }
        g_run.last.alloc_census_words[0] = g_run.last.alloc_census_words[1] = 1;
        g_run.last.alloc_census_words[2] = 2;
        g_run.last.alloc_census_words[8] = 3;
        g_run.last.alloc_census_words[19] = 37;
        g_run.last.alloc_census_words[20] = 512;
        g_run.last.alloc_census_words[21] = 4;
        g_run.last.collide_words[1] = i == 1 ? 4 : 0;
        for (uint32_t k = 0; k < KNTWR_COLLIDE_PHASE_WORDS; ++k) g_run.last.collide_phase_words[k] = 71 + k;
        for (uint32_t k = 0; k < KNTWR_COLLIDE_EFFECT_WORDS; ++k) g_run.last.collide_effect_words[k] = 91 + k;
        for (uint32_t k = 0; k < KNTWR_COLLIDE_PIPELINE_WORDS; ++k) g_run.last.collide_pipeline_words[k] = 111 + k;
        for (uint32_t k = 0; k < KNTWR_COLLIDE_TAIL_WORDS; ++k) g_run.last.collide_tail_words[k] = 182 + k;
        for (uint32_t k = 0; k < KNTWR_COLLIDE_ORDER_WORDS; ++k) g_run.last.collide_order_words[k] = 240 + k;
        g_run.last.soldier_batch_words[2*KNTWR_BATCH_folded + 1] = 7;
        g_run.last.soldier_batch_words[2*(KNTWR_BATCH_COUNT+KNTWR_BATCH_fallbacks)] = 33;
        g_run.last.soldier_batch_words[2*KNTWR_BATCH_a_cpu_us] = 54321;
        g_run.last.soldier_batch_words[2*(KNTWR_BATCH_COUNT+KNTWR_BATCH_prioritized)] = 654;
        g_run.last.soldier_compact_words[2*KNTWR_COMPACT_skipped+1] = 2;
        g_run.last.soldier_compact_words[2*KNTWR_COMPACT_b_other_cycles] = 1234;
        g_run.last.soldier_melee_words[2*KNTWR_MELEE_uses+1] = 3;
        g_run.last.soldier_melee_words[2*KNTWR_MELEE_unchanged] = 207;
        g_run.last.soldier_path_words[2*KNTWR_PATH_children+1] = 4;
        g_run.last.soldier_path_words[2*(KNTWR_PATH_COUNT+KNTWR_PATH_root)] = 209;
        g_run.last.soldier_burst_words[2*KNTWR_BURST_fire_uses+1] = 5;
        g_run.last.soldier_window_words[4*KNTWR_WINDOW_COUNT+2*KNTWR_WINDOW_cache_refreshed+1] = 6;
        g_run.last.soldier_window_words[6*KNTWR_WINDOW_COUNT+2*KNTWR_WINDOW_rider_uses+1] = 3;
        g_run.last.soldier_window_words[6*KNTWR_WINDOW_COUNT+2*KNTWR_WINDOW_fire_turns] = 53;
        g_run.last.soldier_window_words[6*KNTWR_WINDOW_COUNT+2*KNTWR_WINDOW_fire_reject_ray] = 7;
        g_run.last.soldier_window_words[6*KNTWR_WINDOW_COUNT+2*KNTWR_WINDOW_melee_us] = 71;
        g_run.last.soldier_ordered_words[8*KNTWR_ORDERED_COUNT+4*KNTWR_ORDERED_active_uses+1] = 7;
        g_run.last.soldier_ordered_words[8*KNTWR_ORDERED_COUNT+4*KNTWR_ORDERED_active_uses+2] = 91;
        g_run.last.soldier_recovery_words[8]=43;
        g_run.last.soldier_recovery_words[15]=12;
        g_run.last.soldier_gate_words[8*KNTWR_GATE_COUNT+4*KNTWR_GATE_attack_order+1]=3;
        g_run.last.soldier_gate_words[8*KNTWR_GATE_COUNT+4*KNTWR_GATE_attack_order+2]=73;
        for (unsigned i=0;i<KNTWR_SOLDIER_ROW_WORDS;++i) g_run.last.soldier_row_words[i]=101+i;
        g_run.last.soldier_link_words[1]=3;
        g_run.last.soldier_link_words[2]=97;
        uint32_t *detail=g_run.last.soldier_detail_words;
        detail[12*KNTWR_DETAIL_COUNT+4*KNTWR_DETAIL_active_wait]=73;
        uint32_t *worst = g_run.last.soldier_burst_words + 4*KNTWR_BURST_COUNT;
        worst[KNTWR_WORST_tick] = 2721;
        worst[KNTWR_WORST_ordinal] = 1991;
        worst[KNTWR_WORST_b_participants] = 7;
        worst[KNTWR_WORST_COUNT+2*KNTWR_TAIL_watcher_begin] = 197;
        worst[KNTWR_WORST_COUNT+2*KNTWR_TAIL_watcher_begin+1] = 14231;
        worst[KNTWR_WORST_COUNT+2*KNTWR_TAIL_REASON_COUNT+KNTWR_BURST_fresh_uses] = 357;
        /* Distinct words also in the off case: presence must depend on the CLI request. */
        uint32_t *w = g_run.last.render_diagnostic_words;
        for (uint32_t k = 3; k < KNTWR_RENDER_DIAGNOSTIC_WORDS; ++k) w[k] = 1000 + k;
        w[0] = w[1] = 1;
        w[2] = 0;
        w[81] = 0x88760827u; /* weighted.single.draw_last_failure_hresult */
        LARGE_INTEGER phase_frequency;
        if (!QueryPerformanceFrequency(&phase_frequency)) return 1;
        g_run.last.loco_words[1] = 4;
        const uint32_t stores[] = {i == 1 ? 37 : 0, 31, 17, i == 1 ? 19 : 0, i == 1 ? 50 : 0, 81};
        memcpy(g_run.last.loco_store_words, stores, sizeof(stores));
        for (unsigned j = 0; j < KNTWR_LOCO_TICK_PASS_WORDS; ++j) g_run.last.loco_tick_pass_words[j] = 101 + j;
        for (unsigned j = 0; j < KNTWR_LOCO_FUSION_WORDS; ++j) g_run.last.loco_fusion_words[j] = 201 + j;
        for (unsigned j = 0; j < KNTWR_LOCO_REPEAT_WORDS; ++j) g_run.last.loco_repeat_words[j] = 301 + j;
        for (unsigned j = 0; j < KNTWR_LOCO_GRID_MAP_WORDS; ++j) g_run.last.loco_grid_map_words[j] = 326 + j;
        for (unsigned j = 0; j < KNTWR_LOCO_TAIL_WORDS; ++j) g_run.last.loco_tail_words[j] = 328 + j;
        for (unsigned j = 0; j < KNTWR_LOCO_STALL_WORDS; ++j) g_run.last.loco_stall_words[j] = 411 + j;
        for (unsigned j = 0; j < KNTWR_LOCO_STEADY_WORDS; ++j) g_run.last.loco_steady_words[j] = 501 + j;
        for (unsigned j = 0; j < KNTWR_LOCO_GROUND_WORDS; ++j) g_run.last.loco_ground_words[j] = 521 + j;
        for (unsigned j = 0; j < KNTWR_LOCO_MOTION_WORDS; ++j) g_run.last.loco_motion_words[j] = 531 + j;
        for (unsigned j=0;j<KNTWR_LOCO_STREAM_WORDS;++j) g_run.last.loco_stream_words[j]=550+j;
        uint32_t *locoWorst = g_run.last.loco_worst_words;
        locoWorst[0] = 5029; locoWorst[1] = 67400; locoWorst[2] = 123; locoWorst[3] = 2;
        locoWorst[7] = 499; locoWorst[8] = 127713; locoWorst[10] = 6075; locoWorst[18] = 59300;
        locoWorst[19] = 77; locoWorst[20] = 1; locoWorst[69] = 9; locoWorst[72] = 412;
        const uint32_t busy[] = {3, 12, 950, 2, 1, 4, 0, 1,
            1000, 0, 0, 2000, 0, 0, 22, 33, 1, 3, 12, 950, 2, 120, 4, 712};
        memcpy(g_run.last.pool_busy_words, busy, sizeof busy);
        memcpy(g_run.last.pool_busy_words + 9, "locoown", 7);
        memcpy(g_run.last.pool_busy_words + 12, "visual", 6);
        uint32_t *dispatchTail = g_run.last.pool_tail_words;
        dispatchTail[0] = 2; dispatchTail[1] = 78000; dispatchTail[5] = 1886; dispatchTail[12] = 71; dispatchTail[13] = 1;
        memcpy(dispatchTail+3,"locoown",7);
        dispatchTail[16] = 8; dispatchTail[19] = 77930; dispatchTail[21] = 90; dispatchTail[22] = 2;
        dispatchTail[23] = 83; dispatchTail[24] = 400; dispatchTail[25] = 77929; dispatchTail[26] = 73; dispatchTail[27] = 3;
        uint32_t *clock = g_run.last.loco_clock_words;
        clock[0] = 19; clock[5] = 17; clock[6] = 2; clock[11] = 1;
        clock[29] = 1; clock[30] = 2; clock[31] = 58; clock[32] = 60000;
        clock[36] = 4; clock[42] = 1; clock[45] = 4; clock[46] = 4;
        clock[51] = clock[62] = 313; clock[63] = (uint32_t)-1; clock[64] = 1;
        clock[52] = clock[65] = 14; clock[53] = clock[66] = 91;
        clock[243] = 11; clock[265] = 3;
        g_run.last.loco_owned_phase_words[30] = 31;
        g_run.last.loco_owned_phase_words[31] = i == 1 ? 37 : 0;
        g_run.last.loco_owned_detail_words[14] = i == 1 ? 41 : 0;
        g_run.last.loco_owned_detail_words[15] = i == 1 ? 43 : 0;
        g_run.last.loco_words[47] = i == 1 ? 47 : 0;
        g_run.last.avoidance_words[1] = 7;
        for (unsigned j = 0; j < KNTWR_COLLIDE_STALL_WORDS; ++j) g_run.last.collide_stall_words[j] = 610+j;
        g_run.last.collide_worst_words[17]=7;
        for (uint32_t k=0; k<KNTWR_COLLIDE_PACKET_WORDS; ++k) g_run.last.collide_packet_words[k]=400+k;
        g_run.last.ai_score_run_words[0]=27; g_run.last.ai_score_run_words[1]=11;
        g_run.last.ai_score_terms_words[0]=22; g_run.last.ai_score_terms_words[1]=16;
        for (unsigned j=0;j<KNTWR_COLLIDE_FOLD_WORDS;++j) g_run.last.collide_fold_words[j]=19+j;
        for (unsigned j=0;j<KNTWR_CONTACT_BATCH_WORDS;++j) g_run.last.contact_batch_words[j]=31+j;
        for (unsigned j=0;j<KNTWR_COLLIDE_PROJECTION_WORDS;++j) g_run.last.collide_projection_words[j]=46+j;
        for (unsigned j=0;j<KNTWR_GROUP_WORDS/2;++j) g_run.last.group_words[j*2]=j+8;
        memcpy(g_run.last.group_words+66,&phase_frequency.QuadPart,8);
        const uint32_t collisionWorst[]={2825,21000,400,50,1,1,4,0,16000,32};
        memcpy(g_run.last.collide_worst_words+26,collisionWorst,sizeof collisionWorst);
        const uint32_t planner[]={10,3,2700,800,2825,74360,85000,4200,80430,1220,4552,74360,1518,2,2,2,2,0,2,770,74226,30,18};
        memcpy(g_run.last.planner_tail_words,planner,sizeof planner);
        for (unsigned j = 0; j < KNTWR_AVOIDANCE_TRACKER_WORDS/2; ++j) {
            g_run.last.avoidance_tracker_words[2*j] = j;
            g_run.last.avoidance_tracker_words[2*j+1] = 2;
        }
        for (unsigned j = 0; j < KNTWR_AVOIDANCE_REFUSAL_COUNT; ++j) {
            g_run.last.avoidance_refusal_words[2*j] = j;
            g_run.last.avoidance_refusal_words[2*j+1] = 1;
        }
        uint64_t original[] = {11*phase_frequency.QuadPart, 3*phase_frequency.QuadPart};
        memcpy(g_run.last.avoidance_refusal_words + 2*KNTWR_AVOIDANCE_REFUSAL_COUNT, original, sizeof original);
        for (unsigned j = 0; j < KNTWR_AVOIDANCE_PHASE_COUNT; ++j) {
            uint64_t row[] = {5+j, phase_frequency.QuadPart * (7+j), phase_frequency.QuadPart * (1+j),
                              (1ULL << 32) + j, 500+j, 400+j};
            memcpy(g_run.last.avoidance_words + 2*KNTWR_AVOIDANCE_COUNTER_COUNT + 12*j, row, sizeof row);
        }
        for (unsigned j = 0; j < KNTWR_REMAINDER_COUNT; ++j) {
            uint64_t fields[] = {(1ULL << 32) + j, phase_frequency.QuadPart * (5000 + j), phase_frequency.QuadPart * (1 + j)};
            memcpy(g_run.last.tick_remainder_words + 6*j, fields, sizeof(fields));
        }
        if (i == 2) {
            uint32_t *row = g_run.last.army_regroup_words;
            g_run.last.queue_pack_words[0] = 147;
            g_run.last.queue_pack_words[1] = 23;
            const uint32_t slots[] = {141, 128, 3, 10, 6, 7, 2};
            memcpy(g_run.last.army_queue_words, slots, sizeof slots);
            row[0] = 24; row[1] = UINT32_MAX; row[2] = 7; row[3] = 1;
            if (!order_open(&g_run.orders,GetCurrentProcessId(),argv[i])) return 1;
            OrderStream *s=g_run.orders.stream;
            s->battles=1;
            const uint32_t events[][3]={{1,OrderPush,100},{3,OrderHalt,0},{6,OrderPush,105},{7,OrderMove,0},
                {10,OrderHalt,0},{11,OrderPush,201},{12,OrderPush,201},{13,OrderMove,0},
                {18,OrderHalt,0},{19,OrderPush,201},{48,OrderMove,0},{49,OrderTarget,0},{50,OrderIssue,0}};
            for (unsigned j=0;j<_countof(events);++j) {
                OrderEvent *e=&s->events[j];
                e->battle=e->ai=1; e->unit=1234; e->alliance=3;
                e->tick=events[j][0]; e->kind=events[j][1]; e->x=(float)events[j][2];
                if (e->kind==OrderPush) { e->type=0x1321CA4; e->caller=0x7C8BD0; }
                if (e->kind==OrderTarget) { e->origin=24; e->target=37; e->trigger=1; }
                if (e->kind==OrderIssue) { e->trigger=OrderPeriodic; e->members=750; }
            }
            s->written=_countof(events);
            if (!order_drain(&g_run.orders)) return 1;
        }
        const uint32_t erase_words[] = {1, i == 1, 47, 45, 2, 13, 3, ERROR_INVALID_DATA};
        memcpy(g_run.last.effect_erase_words, erase_words, sizeof erase_words);
        const uint32_t compact_words[] = {1, i == 1, 77, 31, 106, 0x80000001u, 4, 9, 2, 5, 46, 7, 3, 2, ERROR_INVALID_DATA, 0};
        memcpy(g_run.last.effect_compact_words, compact_words, sizeof compact_words);
        const uint32_t cull_words[] = {1, i == 1, 15, 3, 0x80000001u, 2, 9, 6, 7, 8, 4, ERROR_INVALID_DATA};
        memcpy(g_run.last.far_cull_words, cull_words, sizeof cull_words);

        const uint32_t cloth_words[] = {1, i == 1, 9, 40, 30, 10, 2, 3, 4, 17, 2, 0};
        memcpy(g_run.last.cloth_stream_words, cloth_words, sizeof(cloth_words));
        const uint32_t reuse_words[] = {1, 1, 3, 110, 80, 30, 4, 5, 6, 0x80000001u, 7, 0, 8, 9, 10, 11};
        if (i == 1) memcpy(g_run.last.impostor_stream_words, reuse_words, sizeof reuse_words);
        else ZeroMemory(g_run.last.impostor_stream_words, sizeof g_run.last.impostor_stream_words);
        const uint32_t actor_words[] = {2, i == 1 ? 3 : 1, 41, 5, 17, 3, i == 1 ? 0 : 2, i == 1 ? 0 : ERROR_INVALID_DATA};
        memcpy(g_run.last.actor_frame_words, actor_words, sizeof actor_words);
        if (!write_receipt(&g_run, 0)) return 1;
        if (i == 1) {
            o->tick_log[0] = 0;
            o->attribution = TRUE;
            o->mask &= ~(KNTWR_EFFECT_ERASE | KNTWR_ACTOR_FRAME | KNTWR_FAR_CULL);
            configure_runtime(&g_run);
            /* No --tick-log: retain clocks across polls, cap the ranking, and
               attribute at most each tick's excess to time off the CPU. */
            HeapFree(GetProcessHeap(), 0, g_run.tick_log.entries);
            g_run.tick_log.entries = NULL;
            g_run.tick_log.count = g_run.tick_log.written = 0;
            for (uint32_t j = 0; j < 65; ++j) {
                copy.trace.ring[j].tick = 100 + j;
                copy.trace.ring[j].duration_us = 100000 + j * 1000;
                copy.clocks[j].valid = KNTWR_CLOCK_CYCLES | KNTWR_CLOCK_FAULTS;
                copy.clocks[j].cycles = j < 33 ? (100000 + j * 1000) * 2000 : 160000000;
                copy.clocks[j].faults = 0;
                if (j == 31 || j == 64) {
                    copy.trace.head = copy.trace.written = j + 1;
                    append_tick_log(&g_run, &copy);
                    append_tick_log(&g_run, &copy);
                }
            }
            ZeroMemory(g_run.last.actor_frame_words, sizeof g_run.last.actor_frame_words);
            ZeroMemory(g_run.last.far_cull_words, sizeof g_run.last.far_cull_words);
            ZeroMemory(g_run.last.effect_erase_words, sizeof(g_run.last.effect_erase_words));
            g_run.last.impostor_stream_words[1] = 0;
            g_run.last.impostor_stream_words[11] = ERROR_INVALID_DATA;
            if (swprintf_s(g_run.opt.receipt, _countof(g_run.opt.receipt), L"%ls.probe", argv[i]) < 0 ||
                !write_receipt(&g_run, 0)) return 1;
        }
        if (g_run.tick_log.entries) HeapFree(GetProcessHeap(), 0, g_run.tick_log.entries);
        g_run.tick_log.entries = NULL;
        g_run.tick_log.count = g_run.tick_log.capacity = 0;
        if (g_run.tick_log.clocks) HeapFree(GetProcessHeap(), 0, g_run.tick_log.clocks);
        g_run.tick_log.clocks = NULL;
        order_close(&g_run.orders);
    }
    return 0;
}
