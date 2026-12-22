"""Exercise the launcher's private gate on a suspended copy of its fixture."""
import ctypes as c
import json
import os
from contextlib import ExitStack
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid

k = c.WinDLL('kernel32', use_last_error=True)
k.CreateEventW.restype = k.OpenProcess.restype = c.c_void_p
k.WaitForSingleObject.argtypes = [c.c_void_p, c.c_ulong]
k.SetEvent.argtypes = k.CloseHandle.argtypes = [c.c_void_p]
key = 'KNTWR_MEMORY_TRACE_GATE'


def run(case, root, stack):
    def own(handle):
        if not handle:
            raise c.WinError(c.get_last_error())
        stack.callback(k.CloseHandle, handle)
        return handle

    nonce = uuid.uuid4().hex
    if case == 'bad_nonce':
        nonce = 'x' + nonce[1:]
    output = root / (nonce + '.json')
    marker = root / 'ran'
    ack = Path(str(output) + '.resume.json')
    if case == 'ack_exists':
        ack.write_bytes(b'preserve')
    env = os.environ.copy()
    env.pop(key, None)
    if case != 'plain':
        env[key] = str(output)
    if case == 'truncated':
        env[key] = str(root) + '\\' + 'a' * 4100 + '\\' + output.name
    if case == 'existing':
        output.write_bytes(b'preserve')
    events = {}
    for suffix in ('ready', 'resume', 'abort'):
        if case == 'missing' and suffix == 'abort':
            continue
        name = f'Local\\KNTWRMem.{nonce}.{suffix}'
        events[suffix] = own(k.CreateEventW(None, True, case == 'priority' and suffix != 'ready', name))
    mode = 'deny-resume' if case == 'resume_error' else 'gate'
    cmd = [sys.argv[1], mode, str(marker), '500' if case == 'timeout' else '8000']
    if case == 'controller_exit':
        # Keep the actual parent alive until the outer test holds the grandchild handle.
        cmd = [sys.executable, '-c', 'import subprocess,sys; p=subprocess.Popen(sys.argv[1:]); sys.stdin.read()', *cmd]
    with subprocess.Popen(cmd, env=env, stdin=subprocess.PIPE) as proc:
        if case in ('plain', 'existing', 'missing', 'bad_nonce', 'truncated'):
            assert proc.wait(3) == (0 if case == 'plain' else 3), case
            assert marker.exists() == (case == 'plain'), case
            assert not ack.exists(), case
            assert k.WaitForSingleObject(events['ready'], 0) == 258, case
            if case == 'existing':
                assert output.read_bytes() == b'preserve'
            else:
                assert not output.exists(), case
            return
        assert k.WaitForSingleObject(events['ready'], 3000) == 0, case
        data = json.loads(output.read_bytes())
        assert data['version'] == 1 and all(data[field] > 0 for field in (
            'pid', 'main_thread_id', 'created_filetime', 'qpc', 'qpc_frequency'))
        assert not marker.exists(), case
        assert ack.exists() == (case == 'ack_exists'), case
        if case == 'controller_exit':
            assert data['controller_pid'] == proc.pid
            launcher = own(k.OpenProcess(0x100000, False, data['parent_pid']))
            child = own(k.OpenProcess(0x100000, False, data['pid']))
            proc.stdin.close()
            assert proc.wait(3) == 0
            assert k.WaitForSingleObject(launcher, 3000) == 0
            assert k.WaitForSingleObject(child, 0) == 0
        else:
            assert data['parent_pid'] == proc.pid and data['controller_pid'] == os.getpid()
            if case in ('resume', 'abort', 'ack_exists', 'resume_error'):
                child = own(k.OpenProcess(0x100000, False, data['pid']))
                assert k.WaitForSingleObject(child, 100) == 258 and not marker.exists()
                assert k.SetEvent(events['abort' if case == 'abort' else 'resume'])
                expected = {'resume': 0, 'abort': 3}.get(case, 4)
                assert proc.wait(3) == expected, case
                assert k.WaitForSingleObject(child, 0) == 0
            else:
                assert proc.wait(3) == 3, case
        if case == 'ack_exists':
            assert ack.read_bytes() == b'preserve'
            return  # ResumeThread succeeded; the child may already have run.
        assert marker.exists() == (case == 'resume'), case
        if case == 'resume':
            resumed = json.loads(ack.read_bytes())
            for field in ('version', 'pid', 'main_thread_id', 'qpc_frequency'):
                assert resumed[field] == data[field], field
            assert resumed['previous_suspend_count'] == 1
            assert data['qpc'] <= resumed['qpc_before'] <= resumed['qpc_after']
        else:
            assert not ack.exists(), case


for scenario in ('plain', 'resume', 'resume_error', 'ack_exists', 'abort', 'priority', 'timeout', 'controller_exit',
                 'existing', 'missing', 'bad_nonce', 'truncated'):
    with tempfile.TemporaryDirectory() as directory, ExitStack() as handles:
        run(scenario, Path(directory).resolve(), handles)
