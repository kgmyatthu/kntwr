/* Exercise the private receipt writer without starting the launcher or a game. */
#define wmain launcher_wmain
#include "../launcher/main.c"
#undef wmain

int wmain(int argc, wchar_t **argv)
{
    static kntwr_trace_storage copy;
    wchar_t log_path[MAXP];
    wchar_t *args[] = {L"kntwr", L"--features", L"all", L"--no-tick-pcore", L"--tick-log", log_path, L"--loco-grid-fusion",
                       L"--ai-ctrl-histogram", L"--ai-ctrl-geometry", L"--ai-ctrl-verify", L"--render-diagnostics", L"--no-impostor-stream-reuse",
                       L"--pool-stall-probe", L"--no-loco-stream-move",
                       L"--no-loco-empty-geometry", L"--no-loco-compact-walk", L"--no-loco-ground-step",
                       L"--brain-stage-census", L"--soldier-work-trace", L"--unit-update-phases", L"--loco-replay-phases",
                       L"--no-collide-dense-redistribution", L"--no-collide-validation-workers", L"--no-loco-split-replay",
                       L"--no-collide-effect-log", L"--no-collide-fused-gather", L"--no-collide-pipeline", L"--no-collide-stream",
                       L"--no-combat-visits", L"--no-collide-reciprocal", L"--no-collide-projection", L"--no-collide-tail", L"--no-collide-slot-order", L"--no-collide-packet-rows", L"--no-collide-fold", L"--no-group-batch", L"--no-avoidance", L"--no-avoidance-trackers", L"--no-tick-clocks", L"--no-pool-rejoin"};
    if (argc != 4 && argc != 6) return 1;
    if (!SetEnvironmentVariableW(L"KNTWR_FRAME_PHASES", L"0")) return 1;
    wchar_t *invalid[] = {L"kntwr", L"--soldier-tail-probe", L"--no-soldier-tail", L"--features", L"all"};
    if (parse_args((int)_countof(invalid), invalid, &g_run.opt) != -1) return 1;
    ZeroMemory(&g_run.opt, sizeof(g_run.opt));
    invalid[1] = L"--soldier-node-phases";
    if (parse_args((int)_countof(invalid), invalid, &g_run.opt) != -1) return 1;
    ZeroMemory(&g_run.opt, sizeof(g_run.opt));
    wchar_t *control[] = {L"kntwr", L"--no-soldier-tail", L"--features", L"all", L"--no-army-queue-pack", L"--no-army-queue-slots", L"--no-loco-worker-stores",
                          L"--no-loco-tile-relinks", L"--no-loco-parked-workers", L"--no-loco-fused-stores", L"--loco-repeat", L"--no-loco-ordinal-map", L"--no-army-samples",
                          L"--no-loco-narrow-stores", L"--no-loco-batch-heads",
                          L"--no-loco-batch-tiles", L"--no-loco-stall-sampling",
                          L"--no-loco-empty-geometry", L"--no-loco-compact-walk", L"--no-loco-ground-step", L"--no-loco-steady-move",
                          L"--no-army-search", L"--no-army-limited", L"--no-army-targets", L"--no-army-index",
                          L"--no-army-batch", L"--no-army-rows", L"--no-army-seed", L"--no-army-reads",
                          L"--no-army-stage-rows", L"--no-army-bids", L"--no-army-steep", L"--no-army-projection",
                          L"--no-army-joint-seed", L"--no-army-settled", L"--no-army-issue", L"--no-army-destinations", L"--no-army-ring-moves", L"--no-army-far-moves", L"--no-army-lazy-moves", L"--no-army-bursts", L"--no-army-generation", L"--army-generation-trace", L"--no-army-objectives", L"--no-army-compact", L"--no-army-terminal"};
    if (parse_args((int)_countof(control), control, &g_run.opt) || (g_run.opt.mask & KNTWR_SOLDIER_TAIL) ||
        g_run.opt.army_queue_pack || g_run.opt.army_queue_slots || g_run.opt.army_samples || !g_run.opt.army_solver_memo ||
        !g_run.opt.no_army_search || !g_run.opt.no_army_limited || !g_run.opt.no_army_targets || !g_run.opt.no_army_index ||
        !g_run.opt.no_army_batch || !g_run.opt.no_army_rows ||
        !g_run.opt.no_army_seed || !g_run.opt.no_army_reads ||
        !g_run.opt.no_army_stage_rows || !g_run.opt.no_army_bids || !g_run.opt.no_army_steep || !g_run.opt.no_army_projection ||
        !g_run.opt.no_army_joint_seed || !g_run.opt.no_army_settled || !g_run.opt.no_army_issue || !g_run.opt.no_army_destinations || !g_run.opt.no_army_ring_moves || !g_run.opt.no_army_far_moves || !g_run.opt.no_army_lazy_moves || !g_run.opt.no_army_bursts || !g_run.opt.no_army_generation || !g_run.opt.army_generation_trace || !g_run.opt.no_army_objectives || !g_run.opt.no_army_compact || !g_run.opt.no_army_terminal ||
        !(loco_flags_from(&g_run.opt) & KNTWR_LOCO_NO_TILE_RELINKS) || !(loco_flags_from(&g_run.opt) & KNTWR_LOCO_NO_PARKED_WORKERS) ||
        !(loco_flags_from(&g_run.opt) & KNTWR_LOCO_NO_FUSED_STORES) || !(loco_flags_from(&g_run.opt) & KNTWR_LOCO_REPEAT) ||
        !(loco_flags_from(&g_run.opt) & KNTWR_LOCO_NO_ORDINAL_MAP) ||
        !(loco_flags_from(&g_run.opt) & KNTWR_LOCO_NO_BATCH_HEADS) ||
        !(loco_flags_from(&g_run.opt) & KNTWR_LOCO_NO_BATCH_TILES) || !(loco_flags_from(&g_run.opt) & KNTWR_LOCO_NO_STALL_SAMPLING) ||
        !(loco_flags_from(&g_run.opt) & KNTWR_LOCO_NO_EMPTY_GEOMETRY) || !(loco_flags_from(&g_run.opt) & KNTWR_LOCO_NO_COMPACT_WALK) ||
        !(loco_flags_from(&g_run.opt) & KNTWR_LOCO_NO_GROUND_STEP) ||
        !(loco_flags_from(&g_run.opt) & KNTWR_LOCO_NO_STEADY_MOVE) ||
        !(loco_flags_from(&g_run.opt) & KNTWR_LOCO_NO_NARROW_STORES) || (loco_flags_from(&g_run.opt) & KNTWR_LOCO_GRID_FUSION) ||
        !(loco_flags_from(&g_run.opt) & KNTWR_LOCO_NO_WORKER_STORES) || g_run.opt.no_loco_split_replay) return 1;
    const uint32_t control_mask = g_run.opt.mask;
    if (!(control_mask & KNTWR_CLOTH_STREAM_REUSE) || !(control_mask & KNTWR_EFFECT_ERASE)) return 1;
    if (!(control_mask & KNTWR_IMPOSTOR_STREAM_REUSE)) return 1;
    if (!(g_run.opt.ai_ctrl_flags & KNTWR_NO_AI_PLANNER_INLINE)) return 1;
    wchar_t *cloth[] = {L"kntwr", L"--features", L"all", L"--no-cloth-stream-reuse"};
    ZeroMemory(&g_run.opt, sizeof(g_run.opt));
    if (parse_args((int)_countof(cloth), cloth, &g_run.opt) ||
        g_run.opt.mask != ((control_mask | KNTWR_SOLDIER_TAIL) & ~KNTWR_CLOTH_STREAM_REUSE)) return 1;
    cloth[2] = L"cloth-stream-reuse";
    ZeroMemory(&g_run.opt, sizeof(g_run.opt));
    if (parse_args(3, cloth, &g_run.opt) || g_run.opt.mask != KNTWR_CLOTH_STREAM_REUSE) return 1;
    wchar_t *erase[] = {L"kntwr", L"--features", L"effect-erase", L"--no-effect-erase"};
    ZeroMemory(&g_run.opt, sizeof(g_run.opt));
    if (parse_args(1, erase, &g_run.opt) || g_run.opt.mask != (control_mask | KNTWR_SOLDIER_TAIL)) return 1;
    ZeroMemory(&g_run.opt, sizeof(g_run.opt));
    if (parse_args((int)_countof(erase), erase, &g_run.opt) != -1) return 1;
    ZeroMemory(&g_run.opt, sizeof(g_run.opt));
    if (parse_args(3, erase, &g_run.opt) || g_run.opt.mask != KNTWR_EFFECT_ERASE) return 1;
    g_run.cfg.enabled_mask = g_run.opt.mask;
    if (swprintf_s(g_run.opt.receipt, _countof(g_run.opt.receipt), L"%ls.solo", argv[1]) < 0 ||
        !write_receipt(&g_run, 0)) return 1;
    wchar_t *reuse[] = {L"kntwr", L"--features", L"impostor-stream-reuse", L"--no-impostor-stream-reuse"};
    ZeroMemory(&g_run.opt, sizeof(g_run.opt));
    if (parse_args(3, reuse, &g_run.opt) || g_run.opt.mask != KNTWR_IMPOSTOR_STREAM_REUSE) return 1;
    g_run.cfg.enabled_mask = g_run.opt.mask;
    if (swprintf_s(g_run.opt.receipt, _countof(g_run.opt.receipt), L"%ls.reuse", argv[1]) < 0 ||
        !write_receipt(&g_run, 0)) return 1;
    ZeroMemory(&g_run.opt, sizeof(g_run.opt));
    if (parse_args(4, reuse, &g_run.opt) != -1) return 1;
    reuse[2] = L"all";
    ZeroMemory(&g_run.opt, sizeof(g_run.opt));
    if (parse_args(4, reuse, &g_run.opt) ||
        g_run.opt.mask != ((control_mask | KNTWR_SOLDIER_TAIL) & ~KNTWR_IMPOSTOR_STREAM_REUSE)) return 1;
    reuse[3] = L"--render-diagnostics";
    ZeroMemory(&g_run.opt, sizeof(g_run.opt));
    if (parse_args(4, reuse, &g_run.opt) != -1) return 1;
    ZeroMemory(&g_run.opt, sizeof(g_run.opt));
    if (!SetEnvironmentVariableW(L"KNTWR_FRAME_PHASES", L"1") || parse_args(3, reuse, &g_run.opt) != -1 ||
        !SetEnvironmentVariableW(L"KNTWR_FRAME_PHASES", L"0")) return 1;
    wchar_t *fixed_inline[] = {L"kntwr", L"--features", L"all", L"--ai-planner-inline"};
    ZeroMemory(&g_run.opt, sizeof(g_run.opt));
    if (parse_args((int)_countof(fixed_inline), fixed_inline, &g_run.opt) ||
        (g_run.opt.ai_ctrl_flags & KNTWR_NO_AI_PLANNER_INLINE)) return 1;
    wchar_t *diagnostics[] = {L"kntwr", L"--features", L"all", L"--no-ai-ctrl-memo", L"--ai-ctrl-phases", L"--no-ai-planner-inline", L"--no-ai-score-run", L"--no-ai-score-range", L"--no-ai-score-terms"};
    ZeroMemory(&g_run.opt, sizeof(g_run.opt));
    if (parse_args((int)_countof(diagnostics), diagnostics, &g_run.opt) ||
        !(g_run.opt.ai_ctrl_flags & KNTWR_NO_AI_PLANNER_INLINE) ||
        !(g_run.opt.ai_ctrl_flags & KNTWR_NO_AI_SCORE_RUN) ||
        !(g_run.opt.ai_ctrl_flags & KNTWR_NO_AI_SCORE_TERMS) ||
        !(g_run.opt.ai_ctrl_flags & KNTWR_NO_AI_SCORE_RANGE) ||
        !g_run.opt.no_ai_ctrl_memo || !(g_run.opt.ai_ctrl_flags & KNTWR_AI_CTRL_PHASES)) return 1;
    wchar_t *trace[] = {L"kntwr",L"--features",L"profile",L"--large-battle",L"--workers",L"8",
                        L"--unit-order-trace",L"--receipt",argv[2]};
    ZeroMemory(&g_run.opt,sizeof(g_run.opt));
    if (parse_args((int)_countof(trace),trace,&g_run.opt) || !g_run.opt.unit_order_trace ||
        g_run.opt.army_samples || g_run.opt.army_solver_memo || g_run.opt.mask != KNTWR_PROFILE) return 1;
    trace[6] = L"--tick-digest=end";
    ZeroMemory(&g_run.opt,sizeof(g_run.opt));
    if (parse_args((int)_countof(trace),trace,&g_run.opt) || !g_run.opt.tick_digest || !g_run.opt.tick_digest_end) return 1;
    trace[6] = L"--tick-digest=sites:2600";
    ZeroMemory(&g_run.opt,sizeof(g_run.opt));
    if (parse_args((int)_countof(trace),trace,&g_run.opt) || g_run.opt.digest_sites!=2600 || !g_run.opt.tick_digest_end) return 1;
    trace[6] = L"--tick-digest=invalid";
    ZeroMemory(&g_run.opt,sizeof(g_run.opt));
    if (parse_args((int)_countof(trace),trace,&g_run.opt) != -1) return 1;
    g_run.have_status = TRUE;
    g_run.cfg.ai_prepass_flags = 72;
    for (int i = 1; i <= 2; ++i) {
        ZeroMemory(&g_run.opt, sizeof(g_run.opt));
        if (swprintf_s(log_path, _countof(log_path), L"%ls.bin", argv[i]) < 0 ||
            parse_args(i == 1 ? 9 : (int)_countof(args), args, &g_run.opt) || !g_run.opt.brain_target_cull ||
            !!g_run.opt.no_avoidance_trackers != (i == 2) ||
            !!g_run.opt.no_tick_clocks != (i == 2) ||
            !!g_run.opt.no_pool_rejoin != (i == 2) ||
            !!g_run.opt.pool_stall_probe != (i == 2) || !!(loco_flags_from(&g_run.opt)&KNTWR_LOCO_NO_STREAM_MOVE) != (i == 2) ||
            !!g_run.opt.no_collide_fold != (i == 2) || !!g_run.opt.no_group_batch != (i == 2) ||
            !!g_run.opt.no_collide_reciprocal != (i == 2) || !!g_run.opt.no_combat_visits != (i == 2) ||
            !!g_run.opt.no_collide_projection != (i == 2) ||
            !!g_run.opt.no_avoidance != (i == 2) ||
            !!g_run.opt.no_collide_slot_order != (i == 2) ||
            !!g_run.opt.no_collide_tail != (i == 2) ||
            !!g_run.opt.no_collide_pipeline != (i == 2) || !!g_run.opt.no_collide_stream != (i == 2) ||
            !!g_run.opt.no_collide_effect_log != (i == 2) || !!g_run.opt.no_collide_fused_gather != (i == 2) ||
            !!(loco_flags_from(&g_run.opt) & KNTWR_LOCO_SINGLE_PASS) != (i == 2) ||
            (loco_flags_from(&g_run.opt) & KNTWR_LOCO_NO_WORKER_STORES) ||
            !!(loco_flags_from(&g_run.opt) & KNTWR_LOCO_REPLAY_PHASES) != (i == 2) ||
            !!g_run.opt.brain_stage_census != (i == 2) || !!g_run.opt.unit_update_phases != (i == 2)) return 1;
        if (i == 1) {
            if (g_run.opt.mask != (control_mask | KNTWR_SOLDIER_TAIL) || g_run.opt.soldier_tail_probe) return 1;
            if (g_run.opt.no_soldier_node || g_run.opt.soldier_node_phases) return 1;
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
        } else if (g_run.opt.mask & KNTWR_SOLDIER_TAIL) return 1;
        /* Two new slots straddle the end of the ring. Work must stay paired with the correct tick. */
        copy.trace.entries = KNTWR_TRACE_ENTRIES;
        copy.trace.head = 1;
        copy.trace.written = KNTWR_TRACE_ENTRIES + 1;
        copy.trace.ring[KNTWR_TRACE_ENTRIES - 1].tick = 88;
        copy.trace.ring[0].tick = 89;
        copy.work[KNTWR_TRACE_ENTRIES - 1].searches = 23;
        copy.work[0].searches = 42;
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
        for (uint32_t j=0;j<KNTWR_ARMY_GENERATOR_TRACE_WORDS;++j) g_run.last.army_generator_trace[j]=20+j;
        for (uint32_t j=0;j<KNTWR_ARMY_OBJECTIVE_WORDS;++j) g_run.last.army_objective_words[j]=12+j;
        for (uint32_t j=0;j<KNTWR_ARMY_POLICY_WORDS;++j) g_run.last.army_policy_words[j]=100+j;
        const uint32_t compact[]={97,3,85,4,1,96,2,1,87};
        memcpy(g_run.last.army_compact_words,compact,sizeof compact);
        const uint32_t claims[]={200,9,7,408,3,45,1,70,3,4,0x00C38200};
        memcpy(g_run.last.army_settled_words+KNTWR_ARMY_SETTLED_BASE,claims,sizeof claims);
        if (!write_tick_log(&g_run)) return 1;
        g_run.cfg.ai_ctrl_flags = g_run.opt.ai_ctrl_flags | KNTWR_AI_TARGET_CULL;
        if (i == 1) {
            g_run.cfg.ai_ctrl_flags |= KNTWR_AI_CTRL_PHASES;
            for (uint32_t j = 0; j < KNTWR_AI_CTRL_SCORE_WORDS; ++j) g_run.last.ai_ctrl_score_words[j] = j + 1;
        } else ZeroMemory(g_run.last.ai_ctrl_score_words, sizeof(g_run.last.ai_ctrl_score_words));
        if (wcscpy_s(g_run.opt.receipt, _countof(g_run.opt.receipt), argv[i])) return 1;
        if (i == 2 && argc == 6) {
            FILE *file = NULL;
            if (_wfopen_s(&file, argv[4], L"rb")) return 1;
            size_t rows = fread(&g_run.last, sizeof(g_run.last), 1, file);
            if (fclose(file) || rows != 1 || g_run.last.size != sizeof(g_run.last) || g_run.last.abi != KNTWR_ABI) return 1;
            if (_wfopen_s(&file, argv[5], L"rb")) return 1;
            if (fseek(file, (long)offsetof(kntwr_status, brain_stage_words), SEEK_SET)) { fclose(file); return 1; }
            rows = fread(g_run.last.brain_stage_words, sizeof(g_run.last.brain_stage_words), 1, file);
            if (fclose(file) || rows != 1) return 1;
        } else {
            uint32_t *stage = g_run.last.brain_stage_words;
            stage[KNTWR_STAGE_version] = KNTWR_BRAIN_STAGE_VERSION;
            stage[KNTWR_STAGE_generation] = 2;
            stage[KNTWR_STAGE_calls] = stage[KNTWR_STAGE_attempts] = stage[KNTWR_STAGE_completed] = 1;
            stage[KNTWR_STAGE_occurrences] = stage[KNTWR_STAGE_reason_local_quiet] = 1;
            stage[KNTWR_STAGE_quiet_zero_watcher_commit] = stage[KNTWR_STAGE_quiet_timer_present] = 1;
            stage[KNTWR_STAGE_quiet_callback_qpc_lo] = 123;
            stage[KNTWR_STAGE_quiet_callback_qpc_hi] = 5;
            stage[KNTWR_STAGE_guard_qpc_lo] = 17;
        }
        g_run.last.ai_prepass_census_words[63] = i == 1 ? 0 : KNTWR_AI_PREPASS_CENSUS;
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
        g_run.last.soldier_ordered_words[8*KNTWR_ORDERED_COUNT+4*KNTWR_ORDERED_driver_phase+1] = 7;
        g_run.last.soldier_ordered_words[8*KNTWR_ORDERED_COUNT+4*KNTWR_ORDERED_driver_phase+2] = 91;
        g_run.last.soldier_recovery_words[8]=43;
        g_run.last.soldier_recovery_words[15]=12;
        g_run.last.soldier_gate_words[8*KNTWR_GATE_COUNT+4*KNTWR_GATE_attack_order+1]=3;
        g_run.last.soldier_gate_words[8*KNTWR_GATE_COUNT+4*KNTWR_GATE_attack_order+2]=73;
        for (unsigned i=0;i<KNTWR_SOLDIER_ROW_WORDS;++i) g_run.last.soldier_row_words[i]=101+i;
        g_run.last.soldier_link_words[1]=3;
        g_run.last.soldier_link_words[2]=97;
        uint32_t *detail=g_run.last.soldier_detail_words;
        detail[12*KNTWR_DETAIL_COUNT+4*KNTWR_DETAIL_active_wait]=73;
        detail+=16*KNTWR_DETAIL_COUNT;
        detail[KNTWR_WORST_tick]=5069;
        detail[KNTWR_WORST_ordinal]=4320;
        detail[KNTWR_SOLDIER_WORST_STRIDE+2*KNTWR_GATE_begin_attack]=3789;
        detail[KNTWR_SOLDIER_WORST_STRIDE+2*(KNTWR_GATE_COUNT+KNTWR_ORDERED_COUNT+KNTWR_DETAIL_active_wait)+1]=129;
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
        for (unsigned j = 0; j < KNTWR_LOCO_GRID_REASON_WORDS; ++j) g_run.last.loco_grid_reason_words[j] = 321 + j;
        for (unsigned j = 0; j < KNTWR_LOCO_GRID_MAP_WORDS; ++j) g_run.last.loco_grid_map_words[j] = 326 + j;
        for (unsigned j = 0; j < KNTWR_LOCO_TAIL_WORDS; ++j) g_run.last.loco_tail_words[j] = 328 + j;
        for (unsigned j = 0; j < KNTWR_LOCO_STALL_WORDS; ++j) g_run.last.loco_stall_words[j] = 411 + j;
        for (unsigned j = 0; j < KNTWR_LOCO_STEADY_WORDS; ++j) g_run.last.loco_steady_words[j] = 501 + j;
        for (unsigned j = 0; j < KNTWR_LOCO_GROUND_WORDS; ++j) g_run.last.loco_ground_words[j] = 521 + j;
        for (unsigned j = 0; j < KNTWR_LOCO_MOTION_WORDS; ++j) g_run.last.loco_motion_words[j] = 531 + j;
        for (unsigned j=0;j<KNTWR_LOCO_STREAM_WORDS;++j) g_run.last.loco_stream_words[j]=550+j;
        if (i==2) {
            uint32_t *stall=g_run.last.pool_stall_words+2;
            g_run.last.pool_stall_words[0]=1;
            stall[0]=4873; memcpy(stall+2,"locoown",7); stall[6]=387; stall[7]=7300; stall[8]=2;
            stall[9]=12310; stall[10]=5; stall[11]=9; stall[12]=525; stall[14]=15360; stall[15]=1; stall[17]=527;
            stall[25]=3; stall[26]=124; stall[31]=1000; stall[32]=1;
            const uint32_t samples[]={388,1,3,0,0,3,0, (uint32_t)-2,0,3,2,2,1,0};
            memcpy(g_run.last.pool_join_words,samples,sizeof samples);
        }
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
        for (unsigned j = 0; j < KNTWR_LOCO_REPLAY_PHASE_WORDS / 4; ++j) {
            uint64_t fields[] = {(1ULL << 32) + j, phase_frequency.QuadPart * (5000 + j)};
            memcpy(g_run.last.loco_replay_phase_words + 4*j, fields, sizeof(fields));
        }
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
        uint32_t *combat=g_run.last.combat_strata_words+3*KNTWR_COMBAT_STRATA_WORDS/4;
        combat[4*15+1]=2; memcpy(combat+4*15+2,&phase_frequency.QuadPart,8);
        combat[4*65+2*5]=91;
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
        for (unsigned j = 0; j < KNTWR_UNIT_PHASE_COUNT; ++j) {
            uint64_t fields[] = {(1ULL << 32) + j, phase_frequency.QuadPart * (5000 + j), phase_frequency.QuadPart * (1 + j)};
            uint32_t *row = j < KNTWR_FORM_PHASE_queue_r2 ? g_run.last.unit_update_phase_words + 6*j :
                            g_run.last.queue_phase_words + 6*(j - KNTWR_FORM_PHASE_queue_r2);
            memcpy(row, fields, sizeof(fields));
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
        g_run.cfg.enabled_mask = g_run.opt.mask;
        const uint32_t erase_words[] = {1, i == 1, 47, 45, 2, 13, 3, ERROR_INVALID_DATA};
        memcpy(g_run.last.effect_erase_words, erase_words, sizeof erase_words);
        const uint32_t cloth_words[] = {1, i == 1, 9, 40, 30, 10, 2, 3, 4, 17, 2, 0};
        memcpy(g_run.last.cloth_stream_words, cloth_words, sizeof(cloth_words));
        const uint32_t reuse_words[] = {1, 1, 3, 110, 80, 30, 4, 5, 6, 0x80000001u, 7, 0, 8, 9, 10, 11};
        if (i == 1) memcpy(g_run.last.impostor_stream_words, reuse_words, sizeof reuse_words);
        else ZeroMemory(g_run.last.impostor_stream_words, sizeof g_run.last.impostor_stream_words);
        if (!write_receipt(&g_run, 0)) return 1;
        if (i == 1) {
            wchar_t *probe[] = {L"kntwr", L"--features", L"all", L"--soldier-tail-probe", L"--no-soldier-node", L"--soldier-node-phases",
                                L"--no-soldier-search-workers", L"--no-soldier-span-cache", L"--no-soldier-linked-prefix",
                                L"--no-soldier-approach", L"--no-soldier-reuse", L"--no-soldier-leaves", L"--no-soldier-batch",
                                L"--no-soldier-compact", L"--no-soldier-links", L"--no-effect-erase"};
            LARGE_INTEGER frequency;
            ZeroMemory(&g_run.opt, sizeof(g_run.opt));
            if (parse_args((int)_countof(probe), probe, &g_run.opt) || !g_run.opt.soldier_tail_probe ||
                !(g_run.opt.mask & KNTWR_SOLDIER_TAIL) || !QueryPerformanceFrequency(&frequency)) return 1;
            if (!g_run.opt.no_soldier_node || !g_run.opt.soldier_node_phases) return 1;
            if (!g_run.opt.no_soldier_search_workers || !g_run.opt.no_soldier_span_cache) return 1;
            for (unsigned k = 0; k < KNTWR_NODE_PART_COUNT; ++k) {
                uint64_t part[] = {k + 1, frequency.QuadPart * (5000 + k), (1ULL << 32) + k};
                memcpy(g_run.last.soldier_node_words + 4 + 6*k, part, sizeof(part));
            }
            for (unsigned k = 0; k < 2; ++k) {
                uint64_t fields[] = {k + 1, frequency.QuadPart * (5000 + k), k ? (1ULL << 32) + k : 0,
                                     frequency.QuadPart * k, frequency.QuadPart * 2 * k,
                                     frequency.QuadPart * 3 * k, frequency.QuadPart * 4 * k};
                memcpy(g_run.last.soldier_tail_words + k * KNTWR_SOLDIER_TAIL_MODE_WORDS, fields, sizeof(fields));
            }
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
            if (g_run.opt.mask != ((control_mask | KNTWR_SOLDIER_TAIL) & ~KNTWR_EFFECT_ERASE)) return 1;
            g_run.cfg.enabled_mask = g_run.opt.mask;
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
    g_run.last.brain_stage_words[KNTWR_STAGE_version] = 1;
    if (wcscpy_s(g_run.opt.receipt, _countof(g_run.opt.receipt), argv[3])) return 1;
    return !write_receipt(&g_run, 0);
}
