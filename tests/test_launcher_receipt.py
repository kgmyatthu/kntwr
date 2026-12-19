"""Check actual launcher receipts with the tick-log analyzer's duplicate-key policy."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from analyze_tick_log import _unique_fields


def check_render(receipt, requested):
    status = receipt['last_status']
    if not requested:
        assert 'render_diagnostics' not in receipt and 'render_diagnostic_words' not in status
        return
    render = receipt['render_diagnostics']
    raw = status['render_diagnostic_words']
    assert len(raw) == 213 and raw[:3] == [1, 1, 0]
    assert render['have_status'] is True and [render[k] for k in ('version', 'installed', 'refused_va')] == raw[:3]
    uploads = ('weighted_upload_sequence weighted_upload_source weighted_upload_hresult weighted_success_sequence '
               'weighted_success_source weighted_upload_failures weighted_failure_sequence weighted_failure_source '
               'weighted_failure_hresult other_effect_calls other_effect_failures other_effect_last_failure_hresult').split()
    assert [render[k] for k in uploads] == raw[9:21] == list(range(1009, 1021))
    row_fields = ('consumed_groups consumed_instances max_group buffer_calls buffer_failures buffer_last_failed_instances '
                  'bind_calls bind_failures bind_last_failed_instances draw_calls draw_instances draw_failures '
                  'draw_last_failure_hresult draw_last_failed_instances draw_last_failed_vertices draw_last_failed_primitives').split()
    for c, renderer in enumerate(('weighted', 'rigid', 'unknown')):
        assert render[f'{renderer}_submitted_at_12519d0'] == raw[3 + c] == 1003 + c
        assert render[f'{renderer}_tagged_at_12519d0'] == raw[6 + c] == 1006 + c
        for m, mode in enumerate(('stream', 'replicated', 'other', 'single')):
            start = 21 + 16 * (4 * c + m)
            assert render[renderer][mode] == dict(zip(row_fields, raw[start:start + 16])), (renderer, mode)
    assert render['weighted']['single']['draw_last_failure_hresult'] == 0x88760827
    assert render['unknown']['single']['draw_last_failed_primitives'] == 1212


def check_brain_stage(receipt, requested, mapped):
    if not requested:
        assert 'brain_stage_census' not in receipt and 'brain_stage_words' not in receipt['last_status']
        return
    stage = receipt['brain_stage_census']
    raw = receipt['last_status']['brain_stage_words']
    assert stage['have_status'] and stage['supported'] and len(raw) == 71 and stage['version'] == 2 and stage['cadence'] == 64
    fields = ('version generation calls attempts completed partial last_complete_tick last_complete_model saturated '
              'occurrences skipped direct_entry move_node route4 route5').split()
    fields.extend('reason_' + reason for reason in (
        'local_quiet unreadable foreign_entry foreign_slot unknown_kind type6 inactive agent_active effects_active '
        'foreign_attachment missing_unit wrong_node wrong_route phase driver watcher order changed_order labels_changed '
        'reset terrain_unknown terrain_blocked gather unlink controller singleton cold_stats cold_classes bonus_row '
        'timer_due unresolved_command unresolved_queue').split())
    fields.extend(f'quiet_{driver}_{commit}' for driver in ('zero_direct', 'zero_watcher', 'nonzero_phase')
                  for commit in ('no_commit', 'commit'))
    fields.extend(('quiet_timer_present runs_1 runs_2_3 runs_4_7 runs_8_15 runs_16_63 runs_64_plus actor_barriers '
                   'timer_barriers capacity_barriers quiet_callback_qpc_lo quiet_callback_qpc_hi other_callback_qpc_lo '
                   'other_callback_qpc_hi guard_qpc_lo guard_qpc_hi list_changes stale').split())
    assert [stage[k] for k in fields] == raw
    assert stage['qpc_frequency'] > 0
    for i, key in enumerate(('quiet_callback', 'other_callback', 'guard')):
        assert stage[key + '_qpc_ticks'] == raw[63 + 2*i] | (raw[64 + 2*i] << 32)
    if not mapped:
        assert stage['quiet_callback_qpc_ticks'] == (5 << 32) + 123 and stage['guard_qpc_ticks'] == 17
        assert stage['quiet_zero_watcher_commit'] == stage['quiet_timer_present'] == 1
        return
    assert raw[2:7] == [129, 3, 2, 1, 770] and stage['stale'] == 1
    assert raw[9:12] == [6, 3, 0] and stage['reason_foreign_entry'] == 3 and stage['list_changes'] == 1
    assert stage['quiet_callback_qpc_ticks'] == 0 and stage['other_callback_qpc_ticks'] > 0 and stage['guard_qpc_ticks'] > 0


def main():
    with tempfile.TemporaryDirectory() as directory:
        paths = [Path(directory) / name for name in ('inactive.json', 'active.json', 'unsupported.json')]
        status = []
        if len(sys.argv) > 2:
            status = [Path(directory) / name for name in ('status.bin', 'stage.bin')]
            for option, output in zip(('--ai-ctrl-status', '--brain-stage-census'), status):
                subprocess.run([*sys.argv[2:], option, output], check=True, timeout=15)
        subprocess.run([sys.argv[1], *paths, *status], check=True, timeout=10)
        probe = json.loads(Path(str(paths[0]) + '.probe').read_text(encoding='utf-8-sig'), object_pairs_hook=_unique_fields)
        solo = json.loads(Path(str(paths[0]) + '.solo').read_text(encoding='utf-8-sig'), object_pairs_hook=_unique_fields)
        assert solo['requested'] == ['effect-erase'] and solo['requested_mask'] == 0x800000
        assert solo['effect_erase'] == dict(requested=True, have_status=False, installed=None)
        reuse = json.loads(Path(str(paths[0]) + '.reuse').read_text(encoding='utf-8-sig'), object_pairs_hook=_unique_fields)
        assert reuse['requested'] == ['impostor-stream-reuse'] and reuse['requested_mask'] == 0x01000000
        assert reuse['impostor_stream_reuse'] == dict(requested=True, have_status=False, installed=None)
        counters = dict(requested=True, have_status=True, version=1, installed=True, renderers=3, calls=110,
                        reused_uploads=80, native_fill_requests=30, unsupported_calls=4, invalidated_renderers=5,
                        failures=6, bytes_avoided=(7 << 32) + 0x80000001, last_refusal=0, discards=8,
                        overlaps=9, unknown_writers=10, source_invalidations=11)
        assert probe['impostor_stream_reuse'] == dict(counters, installed=False, last_refusal=13)
        assert 'effect-erase' not in probe['requested'] and not probe['requested_mask'] & 0x800000
        assert 'effect_erase_words' not in probe['last_status']
        assert probe['effect_erase'] == dict(requested=False, have_status=True, version=0, installed=False,
                                             large_attempts=0, uses=0, refusals=0, shifted_words=0, last_refusal=0)
        clocks = probe['tick_clocks']
        assert clocks['totals']['ticks'] == 65 and clocks['median_cycles_per_us'] == 2000
        assert clocks['off_cpu_excess_us'] == sum(range(33, 65)) * 1000
        assert clocks['off_cpu_excess_with_faults_us'] == 0
        assert [row['tick'] for row in clocks['worst']] == list(range(164, 132, -1))
        rejected = dict(foreign_entry=1, foreign_slot=2, node_other=3, idle_rng=(1 << 32) + 4,
                        inactive=5, foreign_attachment=6, wrong_route=7, driver_setup=(2 << 32) + 8, watcher=9,
                        order=10, timer_due=11, activity=12, path_labels=13, terrain=14, command=15, tail=16,
                        driver_owner=17, driver_frame=18, driver_phase=19, path_reset=20,
                        path_gather=(4 << 32) + 21, driver_secondary=22, path_unlink=23, node_move=24,
                        node_idle=25, node_1347270=(3 << 32) + 26, node_1333e3c=27, path_release=28,
                        watcher_begin=29, tail_controller=30, foreign_mounted=31, foreign_group=32, watcher_begin_1348ea4=33)
        watchers = {f'watcher_begin_{suffix}': i for i, suffix in enumerate((
            '13493b8_allocate', '13493b8_linked', '13472a4_route', 'foreign_call',
            'old_node', 'stop_order', 'stop_subjects', 'stop_controller'), 33)}
        rejected.update({name: (1 << 32) + i for name, i in watchers.items()})
        assert probe['soldier_tail']['rejected'] == rejected
        assert probe['soldier_tail']['idle_abandoned'] == rejected['idle_rng']
        modes = probe['soldier_tail']['modes']
        assert modes == {
            'stock': dict(stages=1, stage_us=5000000000),
            'two_phase': dict(stages=2, stage_us=5001000000, admitted=(1 << 32) + 1,
                              phase_a_us=1000000, duplicate_check_us=2000000, phase_b_us=3000000, phase_c_us=4000000)
        }, modes
        assert probe['soldier_tail']['phase'] == modes['two_phase']
        node = dict(enabled=False, uses=21, fallbacks=5)
        for k, part in enumerate(('grid', 'neighbors', 'reach', 'path', 'roster', 'finish')):
            node[part] = dict(samples=k + 1, us=(5000 + k) * 1000000, items=(1 << 32) + k)
        assert probe['soldier_node_1333e3c'] == node
        assert not probe['soldier_search_workers']['enabled'] and not probe['soldier_span_cache']['enabled']
        assert not probe['soldier_linked_begin']['enabled']
        assert not any(probe['soldier_commit'][key] for key in ('approach', 'reuse', 'leaves'))
        assert not probe['soldier_batch']['enabled']
        assert not probe['soldier_compact']['enabled']
        assert not probe['soldier_melee']['enabled']
        assert not probe['soldier_paths']['enabled']
        assert not probe['soldier_links']['enabled']
        old = json.loads(paths[2].read_text(encoding='utf-8-sig'), object_pairs_hook=_unique_fields)
        assert old['brain_stage_census'] == dict(have_status=True, version=1, supported=False)
        assert old['last_status']['brain_stage_words'][0] == 1
        for path, flags in zip(paths, (0, 1)):
            receipt = json.loads(path.read_text(encoding='utf-8-sig'), object_pairs_hook=_unique_fields)
            if flags:
                import csv
                trace = receipt['unit_order_trace']
                assert trace['events'] == 13 and not trace['io_failed']
                assert trace['ai_units'] == [dict(battle=1, unit=1234, alliance=3, orders=5, actions=0, moves=5,
                    transitions=6, target_changes=1, reissues=1, stutters=1, min_move_ticks=1, median_move_ticks=5)]
                with Path(trace['path']).open(newline='') as sidecar:
                    rows = list(csv.DictReader(sidecar))
                assert rows[0]['issuer_class'] == 'ai_controller'
                assert (rows[-2]['previous_target'], rows[-2]['target'], rows[-2]['projected']) == ('24','37','1')
                assert rows[-1]['trigger'] == 'periodic_path' and rows[-1]['members'] == '750'
            else:
                assert 'unit_order_trace' not in receipt
            raw = Path(str(path) + '.bin').read_bytes()
            stride = 972 if flags else 944
            assert struct.unpack_from('<8sIII', raw) == (b'NTW2TLOG', 9 if flags else 8, stride, 2)
            assert len(raw) == 20 + 2 * stride
            assert [struct.unpack_from('<I', raw, 20 + i * stride)[0] for i in range(2)] == [88, 89]
            assert [row['tick'] for row in receipt['tick_log_summary']] == [88, 89]
            clocks = receipt['tick_clocks']
            if flags:
                assert clocks == {'enabled': False}
            else:
                assert clocks['median_cycles_per_us'] == 2000 and clocks['calibration_ticks'] == 2
                assert clocks['thread'] == dict(id=7, priority=-1, boost_disabled=False, process_priority_class=32, changed=True)
                assert clocks['totals'] == dict(ticks=2, wall_us=250000, cycles=475000000, off_cpu_us=37500,
                                               page_faults=12, cycle_samples=2, fault_samples=2, ticks_with_faults=1)
                assert clocks['over_100ms']['ticks'] == clocks['at_or_under_100ms']['ticks'] == 1
                assert clocks['over_100ms']['off_cpu_us'] == clocks['off_cpu_excess_with_faults_us'] == 37500
                assert clocks['at_or_under_100ms']['off_cpu_us'] == 0 and clocks['excess_us'] == 50000
                assert clocks['off_cpu_ms'] == {'under_1': 1, '1_to_5': 0, '5_to_20': 0, '20_to_50': 1, '50_plus': 0}
                slow, fast = clocks['worst']
                assert (slow['tick'], slow['page_faults'], fast['tick'], fast['page_faults']) == (89, 12, 88, 0)
                assert slow['stages']['site18'] == dict(wall_us=22000, cycles=14000000, off_cpu_us=15000)
                assert slow['stages']['avoidance']['off_cpu_us'] == 5200 and slow['stages']['site6'] is None
            if flags:
                assert receipt['tick_log']['abi'] == 9
                assert [struct.unpack_from('<I', raw, 20 + i * stride + 944)[0] for i in range(2)] == [23, 42]
            else:
                assert 'abi' not in receipt['tick_log']
            check_render(receipt, bool(flags))
            assert receipt['cloth_stream_reuse'] == dict(
                requested=True, have_status=True, version=1, installed=not flags, renderers=9,
                cloth_calls=40, reused_uploads=30, native_fill_requests=10, unsupported_calls=2,
                invalidated_renderers=3, failures=4, bytes_avoided=(2 << 32) + 17, last_refusal=0)
            assert receipt['last_status']['cloth_stream_words'] == [1, 1 - flags, 9, 40, 30, 10, 2, 3, 4, 17, 2, 0]
            assert ('impostor-stream-reuse' in receipt['requested']) == (not flags)
            assert bool(receipt['requested_mask'] & 0x01000000) == (not flags)
            if flags:
                assert 'impostor_stream_words' not in receipt['last_status']
                assert receipt['impostor_stream_reuse'] == dict(dict.fromkeys(counters, 0), requested=False,
                                                               have_status=True, installed=False)
            else:
                assert receipt['impostor_stream_reuse'] == counters
                assert receipt['last_status']['impostor_stream_words'] == [
                    1, 1, 3, 110, 80, 30, 4, 5, 6, 0x80000001, 7, 0, 8, 9, 10, 11]
            assert 'effect-erase' in receipt['requested'] and receipt['requested_mask'] & 0x800000
            assert receipt['effect_erase'] == dict(
                requested=True, have_status=True, version=1, installed=not flags,
                large_attempts=47, uses=45, refusals=2, shifted_words=(3 << 32) + 13, last_refusal=13)
            assert receipt['last_status']['effect_erase_words'] == [1, 1 - flags, 47, 45, 2, 13, 3, 13]
            check_brain_stage(receipt, bool(flags), bool(status))
            phases = receipt['collide']['phases']
            assert phases['dense_redistribution'] is (not flags) and phases['validation_workers'] is (not flags)
            names = ('registry_us owned_cache_us rank_us plan_dispatch_us overlap_redistribute_us deferred_us '
                     'dense_stages dense_contacts validation_batches validation_rows validation_refusals '
                     'tracker_batches tracker_ops remainders deferred_rows').split()
            assert [phases[name] for name in names] == receipt['last_status']['collide_phase_words'] == list(range(71, 86))
            effects = receipt['collide']['effects']
            assert effects['enabled'] is (not flags) and effects['fused_gather'] is (not flags)
            names = ('uses fallbacks serial_contacts tracker_only soldier_writes avoidance different_team '
                     'opaque unsupported unplanned runs fused_gathers unfused_gathers').split()
            assert [effects[name] for name in names] == receipt['last_status']['collide_effect_words'] == list(range(91, 104))
            assert effects['per_solver_tick'] == {name: None if flags else effects[name] / 4 for name in names}
            pipeline = receipt['collide']['pipeline']
            assert pipeline['enabled'] is (not flags) and pipeline['stream_enabled'] is (not flags)
            names = ('uses fallbacks order_hits order_lookups packet_reservations rank_rejects dispatches dispatch_us '
                     'barrier_us between_us validation_us drain_us tracker_dispatch_us worker_tracker_rows '
                     'owner_tracker_rows extra_chunks stream_uses stream_fallbacks fused_validations cross_host_rows '
                     'growth_stops enemy_fence_rows owner_registry_us owner_bin_us owner_rank_us owner_order_us '
                     'owner_fold_us owner_scatter_us owner_stores_us owner_walk_us owner_drain_us owner_other_us').split()
            for phase in 'gather audit cache classify packet incoming reduce commit labels plan bucket validation run'.split():
                names.extend(f'{phase}_{key}' for key in ('dispatches', 'dispatch_us', 'chunks'))
            assert [pipeline[name] for name in names] == receipt['last_status']['collide_pipeline_words'] == list(range(111, 182))
            assert pipeline['per_solver_tick'] == {name: None if flags else pipeline[name] / 4 for name in names}
            tail = receipt['collide']['tail']
            assert tail['enabled'] is (not flags) and tail['slow_above_us'] == 18000
            names = ('repair_uses repair_fallbacks repair_records repair_cells repair_geometry repair_membership '
                     'refused_identity refused_topology enemy_last_uses enemy_last_fallbacks enemy_last_rows '
                     'balance_uses balance_fallbacks packet_mean_us packet_longest_us packet_tail_us '
                     'plan_mean_us plan_longest_us plan_tail_us slow_stages slow_stage_us slow_audit_retries '
                     'slow_repaired slow_balanced slow_enemy_last slow_growth_stops slow_dispatches slow_dispatch_us '
                     'slow_barrier_us slow_between_us slow_contacts slow_pairs slow_rebuilds slow_validations slow_runs').split()
            names.extend(f'slow_{p}_us' for p in 'gather audit cache classify packet incoming reduce commit labels plan bucket validation run'.split())
            names.extend(f'slow_owner_{p}_us' for p in 'registry bin rank order fold scatter stores walk drain other'.split())
            assert [tail[name] for name in names] == receipt['last_status']['collide_tail_words'] == list(range(182, 240))
            order = receipt['collide']['slot_order']
            assert order['enabled'] is (not flags)
            names = ['uses', 'fallbacks', 'records']
            names.extend(f'{p}_cpu_us' for p in 'gather audit cache classify packet incoming reduce commit labels plan bucket validation run'.split())
            assert [order[name] for name in names] == receipt['last_status']['collide_order_words'] == list(range(240, 256))
            stalls = receipt['collide']['stalls']
            names = ('dispatches wall_us cpu_us worker_lanes last_wake_us owner_wait_us join_us '
                     'body_us owner_no_claim max_wake_us max_wait_us max_body_us').split()
            rows = [stalls[group][phase][key] for group in ('normal', 'slow')
                    for phase in 'gather audit cache classify packet incoming reduce commit labels plan bucket validation run'.split()
                    for key in names]
            assert rows == receipt['last_status']['collide_stall_words'] == list(range(610, 922))
            assert stalls['slow']['packet']['helperless'] == 7
            assert receipt['collide']['fold'] == dict(enabled=not flags, uses=19, fallbacks=20, contacts=21, scatter_us=22)
            assert receipt['collide']['reciprocal'] == dict(enabled=not flags, uses=31, fallbacks=32,
                reverse_omitted=33, linked_uses=34, linked_fallbacks=35)
            assert receipt['collide']['projection'] == dict(enabled=not flags, uses=46, fallbacks=47,
                records=48, recomputed=49, plans=50)
            assert receipt['last_status']['collide_projection_words'] == list(range(46, 51))
            packet = receipt['collide']['packet_rows']
            assert packet['enabled'] is (not flags)
            assert (packet['uses'], packet['fallbacks'], packet['middle_stages']) == (400, 401, 402)
            assert packet['packet'] == dict(dispatches=415, wall_us=416, cpu_us=417)
            assert packet['run'] == dict(dispatches=439, wall_us=440, cpu_us=441)
            assert stalls['worst'][0]['prefix'] == [dict(phase='packet', helpers=0, wall_us=16000, chunks=32)]
            ai = receipt['ai_planner_inline']
            assert (ai['uses'], ai['fallbacks'], ai['inline_us'], ai['max_us']) == (10, 3, 2700, 800)
            assert ai['worst'][0]['tick'] == 2825 and ai['worst'][0]['barrier_us'] == 74226
            parts = ('entry call_6063c0 model_c8 model_cc call_6f73c0 spatial_817d20 call_6f3d00 call_600910 '
                     'curve_57e052 curve_57e0a4 cavalry_scan cavalry_sweep reclaim ai_start ai_publish final_hold '
                     'battle_begin battle_finish unattributed').split()
            assert receipt['tick_remainder'] == {
                part: dict(calls=(1 << 32) + j, sum_us=(5000+j)*1000000, max_us=(1+j)*1000000)
                for j, part in enumerate(parts)}
            assert receipt['last_status']['tick_remainder_words'][::6] == list(range(len(parts)))
            avoidance = receipt['avoidance']
            groups = avoidance['groups']
            assert groups['enabled'] is (not flags) and groups['prepared'] == 10 and groups['combat_serial'] == 14
            combat = avoidance['combat_strata']
            assert avoidance['combat_visits'] == dict(enabled=not flags, uses=40, fallbacks=41,
                active_units=42, visits=43, repeated=44, original=45)
            assert receipt['last_status']['contact_batch_words'] == list(range(31, 46))
            assert combat['0-1001']['shapes'] == []
            assert combat['4002+']['shapes'] == [dict(mask=15, groups=2 << 32, us=1000000)]
            assert combat['4002+']['limit_28_last_ge7'] == [0, 0, 0, 0, 0, 91, 0, 0]
            assert receipt['last_status']['combat_strata_words'][-6] == 91
            assert groups['windows'][2]['first_tick'] == 4002 and groups['windows'][2]['model_cc']['sum_us'] == 1000000
            assert avoidance['enabled'] is (not flags) and avoidance['uses'] == 7 << 32
            names = 'uses fallbacks hosts worker_rows owner_rows unit_pairs growth_stops'.split()
            assert avoidance['trackers'] == dict(enabled=not flags, **{key: (2 << 32)+j for j, key in enumerate(names)})
            assert receipt['last_status']['avoidance_tracker_words'][::2] == list(range(len(names)))
            reasons = ('image manager_table manager_slots group_slots pending active_no_workers active_small '
                       'active_limit active_group active_member active_identity').split()
            assert avoidance['refusals'] == {reason: (1 << 32)+j for j, reason in enumerate(reasons)}
            assert avoidance['fallback_sum_us'] == 11000000 and avoidance['fallback_max_us'] == 3000000
            assert receipt['last_status']['avoidance_refusal_words'][:-4:2] == list(range(len(reasons)))
            for j, part in enumerate(('pair_sort pair_match pair_publish secondary_queue active_plan '
                                      'active_check active_move active_commit active_serial').split()):
                assert avoidance[part] == dict(calls=5+j, sum_us=(7+j)*1000000, max_us=(1+j)*1000000,
                                               items=(1 << 32)+j, max_items=500+j, items_at_peak=400+j)
            loco = receipt['loco']
            phase = loco['owned']['phase']
            detail = loco['owned']['detail']['metrics']
            assert phase['split_replay'] is (not flags)
            assert loco['owned']['worker_stores'] == dict(
                enabled=not flags, worker_stored_records=0 if flags else 37, tick_thread_commits=31,
                grid_relinks_performed=17, grid_relinks_skipped=0 if flags else 19,
                dispatch_us=0 if flags else 50, tick_pass_us=81,
                dispatch_us_per_stage=0 if flags else 12.5, tick_pass_us_per_stage=20.25)
            tick = loco['owned']['tick_pass']
            assert tick['tile_relinks'] is (not flags) and tick['parked_workers']
            assert (tick['parked_direct'], tick['parked_wrap']) == (119, 120)
            assert loco['owned']['fusion'] == dict(
                enabled=not flags, stored=201, fallbacks=202, restored=203, relocating_parents=204, early_children=205,
                tick_commits=dict(guarded=206, duplicate=207, relocating=208, child=209, other=210))
            assert loco['owned']['repeat'] == dict(
                enabled=False, hits=301, misses=302, grid_reused=303, pool_us=304,
                barrier_us=305, join_us=306, fold_us=307, participant_cpu_us=308)
            assert loco['owned']['narrow_stores'] == dict(enabled=not flags, uses=309, fallbacks=310)
            assert loco['owned']['grid_fusion'] == dict(
                enabled=not flags and loco['grid_build']['incremental'], uses=311, fallbacks=312, worker_records=313, late_records=314,
                world_candidates=321, late_by_reason=dict(child=322, inactive=323, uncommitted=324, invalid=325))
            assert loco['owned']['ordinal_map'] == dict(
                enabled=not flags and loco['grid_build']['incremental'], uses=326, fallbacks=327, identity=328)
            assert loco['owned']['batch_heads'] == dict(enabled=not flags, uses=333, fallbacks=334, changed=335)
            assert loco['owned']['batch_tiles'] == dict(enabled=not flags, uses=411, fallbacks=412, crossings=413)
            assert loco['owned']['empty_geometry'] == dict(enabled=not flags, uses=1506, fallbacks=504,
                                                          sweeps=501, resolves=502, environments=503)
            assert loco['owned']['compact_walk'] == dict(enabled=not flags, uses=505, fallbacks=506,
                                                        skipped_committed=507, rescans=508, wide_rows=509)
            assert loco['owned']['ground_step'] == dict(enabled=not flags, uses=1043, fallbacks=523,
                                                       moving=521, stationary=522, reused_rects=524, recomputed_rects=525)
            stalls = loco['owned']['stalls']
            ranked = stalls['worst_stages']
            assert [row['stage'] for row in ranked] == [5029, 412]
            assert ranked[0]['tick_cycles'] == (2 << 32) + 123 and ranked[0]['owner_chunks'] == 499
            assert ranked[0]['records'] == 127713 and ranked[0]['child_relocations'] == 6075
            assert ranked[0]['phases']['kernel'] == dict(wall_us=59300, tick_cycles=(1 << 32) + 77)
            assert ranked[0]['phases']['cleanup']['wall_us'] == 9
            assert loco['owned']['steady_move'] == dict(enabled=not flags, uses=531, fallbacks=532, retained_rows=533, checked_rows=534)
            stream = loco['owned']['stream_move']
            assert stream['enabled'] is (not flags) and stream['recovered_stages'] == 553
            assert stream['groups']['children'] == 556 and stream['groups']['fallbacks'] == sum(range(557, 564))
            probe = receipt['pool_stall_probe']
            assert probe['enabled'] is bool(flags) and len(probe['rows']) == int(bool(flags))
            if flags:
                row = probe['rows'][0]
                assert (row['tick'], row['callback'], row['chunk'], row['hard_fault_delta']) == (4873, 'locoown', 387, 2)
                assert row['samples'][0]['state'] == 'Waiting' and row['samples'][0]['reason'] == 'WrPageIn'
                assert row['samples'][1]['state'] == 'Ready' and row['module'] == 'ntdll'
                assert row['lock_owner'] == 1000 and row['lock_role'] == 'visual'
                assert row['samples'][0]['phase'] == 'chunk'
                wait = row['samples'][1]
                assert (wait['phase'], wait['outstanding'], wait['drained_mask']) == ('wait', 0, 3)
                assert wait['ready_mask'] == wait['releasing_mask'] == 2 and wait['waiting_mask'] == 1
            tail = receipt['pool_tail']
            assert tail['enabled'] is (not flags) and not tail['chunk_clocks']
            top, other = tail['rows']
            assert top['callback'] == 'locoown' and top['tick'] == 1886 and top['wall_us'] == 78000
            assert top['owner_cycles'] == (1 << 32) + 71 and top['last_lane'] == 8
            assert top['last_cycles'] == (2 << 32) + 90 and top['last_leave_us'] == 77930
            assert top['last_chunk'] == dict(index=82, start_us=400, finish_us=77929, cycles=(3 << 32) + 73)
            assert other['last_chunk'] is None
            busy = receipt['pool_busy']
            assert busy['rejoin_enabled'] is (not flags) and busy['uses'] == 2 and busy['fallbacks'] == 1
            assert busy['rows'] == [dict(caller='locoown', caller_rva=1000, last_caller_thread=33, caller_is_tick=True,
                                        holder='visual', holder_rva=2000, holder_thread=22, holder_is_tick=False,
                                        same_thread=False, busy_fallbacks=3, inline_chunks=12, inline_us=950,
                                        uses=2, suffix_chunks=120, strict_refusals=4, max_inline_us=712)]
            assert stalls['samples'] == 414 and stalls['slow_overlapping_stages'] == 419
            peak = stalls['worst']
            assert (peak['stage'], peak['owner_cpu_us'], peak['chunk_thread'], peak['chunks']) == (420, 425, 430, 432)
            assert (peak['grown_lanes'], peak['process_faults'], peak['owner_after_last_worker_us']) == (436, 437, 443)
            assert stalls['worst_grid_capture'] == dict(stage=444, capture_us=445, full_builds=446,
                                                       stage_process_faults=447, faults_valid=448, stage_tick_cpu_us=449)
            clocks = stalls['clocks']
            assert clocks['samples'] == 19 and clocks['tick_cycles'] == (2 << 32) + 17
            assert clocks['stage_gap'] == [0, 0, 0, 0, 1] and clocks['stage_gap_ge_20ms']['kernel'] == 3
            assert clocks['worst_stage']['gap'] == dict(phase='kernel', interval='chunk', chunk=58,
                                                      wall_us=60000, cycles=0, call_boundary='none')
            dispatch = clocks['worst_dispatch']
            assert dispatch['phase'] == 'grid_build' and clocks['by_dispatch']['grid_build']['count'] == 11
            assert 'WaitForSingleObject' in dispatch['owner_gap']['call_boundary']
            assert dispatch['lanes'] == [dict(thread=313, priority=-1, boost_disabled=1, first_us=14, finish_us=91)]
            assert dispatch['last_lane']['thread'] == 313 and dispatch['last_lane']['finish_us'] == 91
            tail = loco['owned']['tail']
            phases = ('stage capture kernel pool barrier join fold owner owner_idle stores replay walk relinks '
                      'worker_relinks owner_relinks closed opaque mixed grid registry grid_capture plan build verify other').split()
            assert tail == dict(slow_clamps=329, slow_opaque=330, slow_full_grids=331, slow_participant_cpu_us=332,
                                phases={name: dict(max_us=336+3*j, over_20ms=337+3*j, slow_stage_us=338+3*j)
                                        for j, name in enumerate(phases)})
            assert loco['owned']['lanes'] == dict(
                owner_us=315, idle_us=316, owner_idle_us=317, min_chunks_sum=318, max_chunks_sum=319, capacity_us=320)
            for j, name in enumerate('walk relinks closed opaque stage other worker_relinks owner_relinks mixed'.split()):
                assert tick[name] == dict(records=101 + 2*j, us=102 + 2*j)
            assert phase['metrics']['guarded_commits'] == 31
            assert phase['metrics']['unguarded_commits'] == (0 if flags else 37)
            assert detail['final_pass_records'] == (0 if flags else 41)
            assert detail['list_change_rescans'] == (0 if flags else 43)
            assert loco['metrics']['list_rescan_records'] == (0 if flags else 47)
            if flags:
                phases = ('lookup guard count fields unlink_grid unlink_owner insert_owner insert_grid '
                          'children bookkeeping clock control profiled').split()
                assert receipt['loco']['replay_phases'] == {
                    name: dict(records=(1 << 32) + i, us=(5000 + i) * 1000000) for i, name in enumerate(phases)
                }
            else:
                assert 'replay_phases' not in receipt['loco']
            if flags:
                names = ('command_pop command_check preparation post_preparation fsm commands driver_remove formations '
                         'attachment_remove unit_flags controller_dc8 controller_dcc engagement bookkeeping other').split()
                prep = ('regroup bounds candidates controller_c78 transition controller_c00 reset_formation '
                        'order command attachment other').split()
                forms = ('list_ab4 list_ad0 infantry dirty_a dirty_b aggregate fsm command_predicate '
                         'command_constructor queue tail recorder geometry queue_r2 queue_command_fsm queue_order '
                         'queue_other queue_assign queue_limited queue_unlimited queue_relayout aggregate_gather '
                         'queue_relayout_forced r2_path r2_generate r2_assign r2_rebuild r2_distance r2_free '
                         'r2_periodic r2_finished r2_other').split()
                def rows(labels, start):
                    return {name: dict(calls=(1 << 32) + i, us=(5000 + i) * 1000000, max_us=(1 + i) * 1000000)
                            for i, name in enumerate(labels, start)}
                expected = rows(names, 0)
                expected['preparation'].update(rows(prep, len(names)))
                expected['formations'].update(rows(forms, len(names) + len(prep)))
                assert receipt['unit_update_phases'] == expected
            else:
                assert 'unit_update_phases' not in receipt
            if flags:
                assert 'soldier_tail' not in receipt and 'soldier_node_1333e3c' not in receipt
            else:
                assert receipt['soldier_node_1333e3c'] == dict(enabled=True, uses=21, fallbacks=5)
                assert receipt['soldier_search_workers'] == dict(enabled=True, uses=(1 << 32) + 17, fallbacks=4)
                assert receipt['soldier_span_cache'] == dict(enabled=True, uses=32, fallbacks=2)
                batch = receipt['soldier_batch']
                assert batch['enabled'] and batch['light']['folded'] == 7 << 32 and batch['heavy']['fallbacks'] == 33
                assert batch['light']['a_cpu_us'] == 5432 and batch['heavy']['prioritized'] == 654
                compact = receipt['soldier_compact']
                assert compact['enabled'] and compact['skipped'] == 2 << 32 and compact['b_other_cycles'] == 1234
                melee = receipt['soldier_melee']
                assert melee['uses'] == 3 << 32 and melee['unchanged'] == 207
                assert receipt['soldier_links'] == dict(enabled=True, link_uses=3 << 32, link_fallbacks=97)
                routes = receipt['soldier_paths']
                assert routes['enabled'] and routes['light']['children'] == 4 << 32 and routes['heavy']['root'] == 209
                bursts = receipt['soldier_bursts']
                assert bursts['light']['fire_uses'] == 5 << 32
                windows = receipt['soldier_windows']
                assert windows['enabled'] and windows['2502-4001']['cache_refreshed'] == 6 << 32
                assert windows['4002+']['melee_us'] == 71
                assert windows['4002+']['rider_uses'] == 3 << 32 and windows['4002+']['fire_turns'] == 53
                assert windows['4002+']['fire_reject_ray'] == 7
                assert not receipt['soldier_ordered']['diagnostic']
                assert receipt['soldier_ordered']['2502-4001']['driver_phase'] == dict(steps=7 << 32, us=91)
                assert receipt['soldier_ordered']['2502-4001']['lost_uses'] == 43
                assert receipt['soldier_ordered']['4002+']['release_fallbacks'] == 12
                assert receipt['soldier_gates']['2502-4001']['attack_order'] == dict(steps=3 << 32, us=73)
                assert receipt['soldier_rows'] == dict(inline_rows=101, split_rows=102, callbacks=103, searches=104,
                                                       move_uses=105, move_fallbacks=106, terminal_uses=107, terminal_fallbacks=108)
                detail = receipt['soldier_detail']
                assert detail['4002+']['active_wait']['steps'] == 73
                selected, = detail['selected']
                assert selected['tick'] == 5069 and selected['gates']['begin_attack']['steps'] == 3789
                assert selected['detail']['active_wait']['us'] == 129
                worst, = bursts['worst']
                assert worst['tick'] == 2721 and worst['b_participants'] == 7
                assert worst['classes']['watcher_begin'] == {'steps': 197, 'us': 14231}
                assert worst['work']['fresh_uses'] == 357
                commit = receipt['soldier_commit']
                assert all(commit[key] for key in ('approach', 'reuse', 'leaves'))
                assert commit['dead'] == 4 and commit['approach_uses'] == 1 << 32
                assert commit['linked_transaction_us'] == 3000000
                assert commit['roster_us'] == 3000000 and commit['roster_members'] == 1 << 32
                assert commit['reissue_workers'] == 2 << 32
                assert commit['reissue_edges'] == 1 << 32
                assert commit['control_route'] == 12 and commit['node_other_va'] == 0x1333ea4
                assert commit['class_us'] == commit['class_other_us'] == 3000000
                fields = ('steps repeated same_watcher reissued adjusted installed not_installed reused allocated '
                          'released succeeded pending failed no_submission uses fallbacks').split()
                def linked(row):
                    return {name: (1 << 32) + row * len(fields) + i for i, name in enumerate(fields)}
                assert receipt['soldier_linked_begin'] == dict(linked(0), enabled=True, heavy=linked(1), last=linked(2))
                after = dict(uses=13, fallbacks=7)
                for i, name in enumerate(('validate', 'path', 'visited', 'contacts', 'continuation')):
                    after[name] = dict(samples=i + 1, us=(i + 2)*1000000, items=(1 << 32) + i)
                assert receipt['soldier_after_search'] == after
                samples = {k: dict(samples=0, us=0) for k in rejected}
                heavy = dict(stages=1, admitted=777, phase_c_us=4000000,
                             rejected=dict(dict.fromkeys(rejected, 0), inactive=3),
                             serial=dict(samples, inactive=dict(samples=2, us=3000000)))
                light = dict(serial=dict(samples, watcher_begin=dict(samples=1, us=1000000)))
                for name, i in watchers.items():
                    heavy['rejected'][name] = i - 30
                    heavy['serial'][name] = dict(samples=i, us=i * 1000000)
                    light['serial'][name] = dict(samples=i + 1, us=(i + 1) * 1000000)
                assert receipt['soldier_tail'] == dict(stages=2, admitted=2049, idle_abandoned=rejected['idle_rng'],
                    rejected=rejected, heavy=heavy, light=light,
                    phase=dict(modes['two_phase'], admitted=2049, stage_us=10000000))
            assert receipt['army_queue_pack'] == dict(enabled=True, uses=147 * flags, fallbacks=23 * flags)
            assert receipt['army_queue_slots'] == dict(enabled=True, precomputed=141 * flags, consumed=128 * flags,
                mismatched=3 * flags, unused=10 * flags, fallbacks=6 * flags, forced_uses=7 * flags, forced_fallbacks=2 * flags)
            if not flags:
                summaries = receipt['army_samples']
                assert summaries['enabled']
                for j, part in enumerate(('bounds', 'fatigue', 'aggregate', 'r2_distance', 'path_assignment')):
                    assert summaries[part] == dict(uses=2*j+1, fallbacks=2*j+2)
                assert summaries['peak_other'] == dict(vtable=11, men=12, slot=13, solve_us=18, iterations=19,
                    tick=24, command_type_va=25, total_us=26, outside_solver_us=27, child_va=62, child_us=63)
                assert summaries['peak_fsm'] == dict(vtable=14, men=15, solve_us=20, iterations=21,
                    tick=28, command_type_va=29, total_us=30, outside_solver_us=31)
                assert summaries['peak_relayout'] == dict(vtable=16, men=17, solve_us=22, iterations=23,
                    tick=32, command_type_va=33, total_us=34, outside_solver_us=35, child_va=64, child_us=65)
                for j, name in enumerate(('under_100us', '100us_to_1ms', '1_to_10ms', '10_to_50ms', '50ms_plus')):
                    assert summaries['unit_update'][name] == dict(calls=36+3*j, sum_us=((38+3*j)<<32)+(37+3*j))
                assert summaries['search'] == dict(enabled=True, uses=51, fallbacks=52)
                assert summaries['r2_limited'] == dict(enabled=True, uses=53, fallbacks=54)
                assert summaries['r2_distance_misses'] == dict(no_vector=55, order=56, environment=57)
                assert summaries['targets'] == dict(enabled=True, uses=58, fallbacks=59)
                assert summaries['indexed_search'] == dict(enabled=True, uses=60, fallbacks=61)
                assert summaries['planner_corridor'] == dict(enabled=receipt['large_battle_requested'], uses=155, fallbacks=4)
                trace=summaries['generation_trace']
                assert summaries['planner_objectives']==dict(enabled=receipt['large_battle_requested'], uses=24, fallbacks=25,
                    prefix_hits=12, prefix_misses=13, corridor_hits=14, corridor_misses=15, enemy_scans=16, native_scans=17,
                    melee_rejects=18, melee_native=19, missile_rejects=20, missile_native=21, group_lookups=22, group_reuses=23,
                    native_generators=104, storage_bytes=105, code_bytes=106)
                assert trace['enabled'] and trace['code_bytes']==20 and trace['pin_mask']==21
                assert trace['times']['792440']==dict(calls=40, us=41) and trace['times']['exact_polygon']==dict(calls=54, us=55)
                assert summaries['planner_generation']==dict(enabled=receipt['large_battle_requested'], uses=22, fallbacks=21,
                    endpoint_hits=20, endpoint_misses=19, same_cell=18, route_searches=17, collectors=16,
                    endpoint_us=15, route_us=14, collector_us=13)
                # The fixture does not install the memo/slots prerequisites in cfg.
                assert summaries['r2_generation']==dict(enabled=False, prepared=12, uses=11, fallbacks=10,
                    unused=9, forced_prepared=8, forced_uses=7, first_misses=6, repeat_misses=5,
                    outside_r2=100, issued_r2=101, existing_r2=102, unprojected_r2=103)
                assert summaries['formation_joint_seed']['uses']==9 and summaries['formation_joint_seed']['fallbacks']==28
                assert summaries['target_joint_seed']['higher']==16 and summaries['target_joint_seed']['primary']==17
                assert summaries['dominant']['100us_to_1ms']==[dict(command_type_va=19,calls=20,
                    sum_us=(22<<32)+21,solve_us=(24<<32)+23,men=25)]
                slow,=summaries['slow_ticks']
                assert summaries['settled']['uses']==7 and summaries['settled']['fallbacks']==13
                assert summaries['first_slots']['uses']==94 and summaries['first_slots']['fallbacks']==93
                assert summaries['destinations']['uses']==93 and summaries['destinations']['existing_uses']==32
                assert summaries['ring_moves']['uses']==42 and summaries['ring_moves']['fallbacks']==3
                assert summaries['ring_moves']['cancelled']==41 and summaries['ring_moves']['unused']==30
                assert summaries['far_forced']['uses']==31 and summaries['far_forced']['fallbacks']==4
                assert summaries['far_forced']['seam']==29 and summaries['far_forced']['rows']==16
                assert summaries['terminal_slots']['uses']==20 and summaries['flank_lists']['uses']==18
                assert summaries['compact_pairs']==dict(enabled=False, uses=97, fallbacks=3)
                assert summaries['officer_rows']['prepared']==87 and summaries['officer_rows']['uses']==85 and summaries['officer_rows']['fallbacks']==4
                assert summaries['terminal_cursor']==dict(installed=True, uses=96, fallbacks=2, pin_failures=1)
                assert summaries['slow_ticks'][0]['forced_ring']==5 and summaries['slow_ticks'][0]['far_published']==2
                assert summaries['lazy_moves']['uses']==6 and summaries['lazy_moves']['fallbacks']==1
                burst=summaries['burst_batches']
                assert burst['uses']==20 and burst['implicit']['uses']==16 and burst['crossing']['stale']==7 and burst['missing']['other']==3
                assert summaries['slow_ticks'][0]['owner_cache']==2 and summaries['slow_ticks'][0]['published_command']==6
                assert summaries['destinations']['late']==45 and summaries['destinations']['build_failed']['roles']==39
                assert summaries['settled_sources']['unit_used']==99 and summaries['settled_sources']['missing_other']==85
                assert slow['dispatches']==[dict(kind='samples',helpers=0),dict(kind='exchange',helpers=2),
                                             dict(kind='settled',helpers=3)]
                assert (slow['published'],slow['solve_batch_us'],slow['higher_owner_us'])==(7,408,45)
                assert (slow['tick'],slow['formation_us'],slow['ranged_us'],slow['fsm_6488e0_outside_us'],
                        slow['stage_rest_us'])==(200,208,211,218,223)
                base = 65 + 2 * 16 * 7
                assert summaries['under_1ms_us']['other'] == (base + 17) + ((base + 18) << 32)
                assert summaries['reissue'] == dict(calls=base+19,men=base+20,sum_us=base+21+((base+22)<<32),requests=base+23)
                assert summaries['batch'] == dict(enabled=True, uses=base+24, fallbacks=base+25)
                assert summaries['solver_rows'] == dict(enabled=True, uses=base+28, fallbacks=base+29)
                assert summaries['target_misses']['too_large'] == base+33
                assert summaries['target_max_rows'] == base+42
                for i, name in enumerate(('batch_units','formation_seed','target_seed','nearby','nearest','cursor','regions')):
                    assert summaries[name] == dict(enabled=True, uses=base+43+2*i, fallbacks=base+44+2*i)
                for i, name in enumerate(('stage_rows','bid_scores','steep_search','bid_resolver')):
                    assert summaries[name] == dict(enabled=True, uses=1+2*i, fallbacks=2+2*i)
                assert summaries['under_1ms_detail'][0] == dict(va=9, units=10, sum_us=(12<<32)+11)
                assert summaries['planner']==dict(calls=27,sum_us=(29<<32)+28,max_us=30,reset_us=21,generate_us=22,locked_us=23,resolve_us=24,validate_us=25,orders_us=26)
                assert summaries['flank_misses']['changed']==4 and summaries['stage_row_misses']['role']==7
                assert summaries['bid_batch']['uses']==19 and summaries['group_search']['fallbacks']==32
                for j, name in enumerate(('1_to_10ms', '10ms_plus')):
                    assert summaries['dominant'][name] == [
                        dict(command_type_va=k, calls=k+1, sum_us=((k+3)<<32)+(k+2), solve_us=((k+5)<<32)+(k+4), men=k+6)
                        for k in range(66+j*112, 66+(j+1)*112, 7)]
            regroup = receipt['army_regroup']
            assert regroup == dict(invocations=24 * flags, optimized_components=0xffffffff * flags,
                                   native_components=7 * flags, saturated=bool(flags)), regroup
            assert regroup['saturated'] is bool(flags)
            census = receipt['ai_prepass_census']
            assert (census['requested_flags'], census['flags']) == (72, flags), census
            phases = receipt['ai_ctrl_phases']
            if not flags:
                assert receipt['ai_ctrl_score'] == dict(enabled=True, uses=2, fallbacks=3)
                assert receipt['ai_score_run'] == dict(enabled=False, uses=27, fallbacks=11)
                assert receipt['ai_score_terms'] == dict(enabled=False, uses=22, fallbacks=16)
                assert receipt['ai_score_range'] == dict(enabled=False, uses=36, fallbacks=37, shared_rosters=38, cold_rosters=39)
                assert phases['enabled'] and phases['ticks'] == 6 and phases['moved_pairs'] == 10
                for j, name in enumerate(('rebuild', 'greedy', 'scorer', 'top_two', 'assignment')):
                    base = 13 + 4*j
                    assert phases[name] == dict(calls=base, samples=base+1, sample_qpc=((base+3) << 32) | (base+2))
            else:
                assert phases is None
            geometry = receipt['ai_ctrl_geometry']
            if not flags or not status:
                assert geometry is None, geometry
                continue
            ctrl, cull = receipt['ai_ctrl'], receipt['brain_target_cull']
            assert ctrl['batches'] == ctrl['end_exit'] == 1 and 'id_calls' not in ctrl, ctrl
            assert (cull['mode'], cull['calls'], cull['candidates']) == ('live', 1, 0), cull
            assert geometry == dict(id_calls=2, id_served=1, pose_served=0, dist_calls=0, dist_served=0,
                                    distinct_RV=0, dist_mismatch=0, boundary_repeat=1,
                                    round_hits=0, round_misses=0, round_fallbacks=0), geometry


if __name__ == '__main__':
    main()
