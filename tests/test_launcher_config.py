"""Check launcher config and preflight without a game image or process."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def main():
    launcher, fixture = (Path(arg).resolve() for arg in sys.argv[1:])
    subprocess.run([fixture, 'config'], check=True, timeout=10)
    env = dict(os.environ, KNTWR_FRAME_PHASES='0', KNTWR_EFFECT_ELIGIBILITY_TRACE='0')
    with tempfile.TemporaryDirectory() as directory:
        missing = Path(directory) / 'missing-game'
        receipt = Path(directory) / 'check.json'

        def run(code, *args):
            result = subprocess.run([launcher, '--console', '--game', missing, *args], cwd=directory,
                                    capture_output=True, env=env, encoding='utf-8', timeout=10)
            output = result.stdout + result.stderr
            assert result.returncode == code, (args, result.returncode, output)
            return output

        help_text = run(0, '--receipt', receipt, '--help')
        options = set(re.findall(r'--[a-z][a-z-]*', help_text))
        assert options == set('''--help --version --game --setup --check --no-launch --replay --workers
            --no-steam --console --no-console --focus --allow-concurrent --receipt --tick-log --observe-seconds
            --exit-game-after-observe --inject-timeout --attribution --profile --profile-site --timer-stream --sample-ring
            --tick-digest --render-diagnostics --va-watch --unit-order-trace --crash-dumps'''.split()), help_text
        assert 'KNTWR ' in run(0, '--receipt', receipt, '--version')
        assert not receipt.exists()
        output = run(2, '--check', '--receipt', receipt)
        assert 'crash dumps: OFF' in output
        data = json.loads(receipt.read_text(encoding='utf-8-sig'))
        assert data['pid'] == 0 and 'process_created' not in data
        assert data['workers'] == 8 and data['requested_mask'] == 0x1DF04318
        assert data['cavalry_orbit'] and data['wounded']['pct'] == 0
        assert not data['mounted_officer']['have_status'] and not data['drag_ladder']['have_status']
        assert data['last_status'] is None and data['army_solver'] is None
        assert not {'formation_rank', 'formation_rank_admission_census', 'army_parallel', 'brain2'} & data.keys()
        assert data['ai_ctrl_flags'] == 0x906 and data['army_solver_flags'] == 0x30
        assert data['scheduling_flags'] == 0x40000000
        assert 'attribution: OFF' in output and data['tick_clocks'] == {'enabled': False}
        assert data['tick_trace'] is None and data['overlay'] is None and 'tick_log' not in data
        for flag in ('--attribution', '--profile'):
            output = run(2, '--check', flag, '--receipt', receipt)
            requested = json.loads(receipt.read_text(encoding='utf-8-sig'))
            assert 'attribution: ON' in output and requested['tick_clocks']['enabled'] is True
            assert bool(requested['requested_mask'] & 0x20) == (flag == '--profile')
        assert data['crash_dumps'] is False and not data['gameplay_flags'] & 0x40000
        output = run(2, '--check', '--crash-dumps', '--receipt', receipt)
        assert 'crash dumps: ON' in output
        enabled = json.loads(receipt.read_text(encoding='utf-8-sig'))
        assert enabled['crash_dumps'] is True and enabled['gameplay_flags'] == data['gameplay_flags'] | 0x40000
        receipt.unlink()

        for removed in ('--features=all', '--large-battle', '--no-tick-pcore', '--ai-ctrl-histogram',
                        '--ai-ctrl-geometry', '--no-mounted-officer', '--wounded=50', '--no-drag-ladder',
                        '--no-cavalry-orbit', '--experimental-formation-rank', '--formation-rank-admission-census',
                        '--no-impostor-stream-reuse', '--gameplay-only', '--no-activate', '--no-focus',
                        '--steam', '--validate-only'):
            output = run(1, '--check', '--no-launch', removed)
            assert 'unknown option' in output.lower(), (removed, output)

        for args in [('--workers',), ('--workers=0',), ('--workers', '17'), ('--workers=8x',),
                     ('--profile-site=106',), ('--observe-seconds=604801',), ('--exit-game-after-observe',),
                     ('--receipt', '--profile'), ('--receipt=',), ('--replay',), ('--game=',),
                     ('--inject-timeout=4',), ('--inject-timeout=3601',), ('--tick-log=',), ('--setup',),
                     ('--timer-stream', 'timers.ntt9'), ('--profile', '--timer-stream', 'not-timers.ntt9'),
                     ('--sample-ring', 'samples.nts1', '--receipt', receipt),
                     ('--profile', '--sample-ring', 'samples.nts1'),
                     ('--profile', '--sample-ring', 'not-samples.nts1', '--receipt', receipt),
                     ('--unit-order-trace',), ('--tick-digest',), ('--tick-digest=invalid', '--receipt', receipt),
                     ('--tick-digest=sites:0', '--receipt', receipt), ('--tick-digest=end', '--receipt', 'x' * 4078),
                     ('--tick-digest=sites:4294967296', '--receipt', receipt)]:
            run(1, '--check', '--no-launch', *args)
        assert not receipt.exists()


if __name__ == '__main__':
    main()
