"""Run both real loopback kernel-trace verification cases on demand."""

import asyncio
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import unittest
from uuid import uuid4

from .commands import Result, _capture, trusted_tool
from .local_http import check, detail


class HTTPTraceVerification(unittest.IsolatedAsyncioTestCase):
    async def wait_for_fixture(self, path):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                return json.loads(path.read_text(encoding='utf-8'))
            except FileNotFoundError:
                await asyncio.sleep(0.025)
        self.fail('The transient HTTP service did not publish its loopback port.')

    def system_command(self, argv, *, timeout=6):
        try:
            return _capture(argv, timeout=timeout, limit=8192)
        except (OSError, ValueError, subprocess.SubprocessError):
            return Result('unavailable', stderr='The systemd command could not be completed.')

    def stop_fixture(self, systemctl, unit):
        stopped = self.system_command([systemctl, '--system', '--no-ask-password', 'stop', '--', unit])
        if stopped.returncode:
            active = self.system_command([systemctl, '--system', 'is-active', '--quiet', '--', unit])
            self.assertNotEqual(0, active.returncode, stopped.stderr)

    async def run_fixture(self, mode):
        systemd_run = trusted_tool('systemd-run')
        systemctl = trusted_tool('systemctl')
        self.assertTrue(systemd_run and systemctl, 'The opted-in test needs a local systemd system manager.')
        self.assertTrue(trusted_tool('bpftrace') and trusted_tool('ss'), 'Install trusted bpftrace and ss on the test host.')
        unit = f'faultlens-trace-test-{uuid4().hex}.service'
        with tempfile.TemporaryDirectory(prefix='faultlens-trace-test-') as directory:
            state = Path(directory) / 'state.json'
            command = [
                systemd_run, '--system', '--no-ask-password', '--quiet', '--collect', '--service-type=exec',
                f'--unit={unit}', f'--uid={os.geteuid()}', f'--gid={os.getegid()}',
                '--property=RuntimeMaxSec=20s', '--property=TimeoutStopSec=2s',
                '--property=StandardOutput=null', '--property=StandardError=null',
                str(Path(sys.executable).resolve()), '-I', '-B',
                str(Path(__file__).with_name('_http_trace_fixture.py').resolve()), str(state), mode,
            ]
            try:
                launched = self.system_command(command)
                self.assertEqual(0, launched.returncode, launched.stderr or launched.stdout)
                ready = await self.wait_for_fixture(state)
                properties = self.system_command([
                    systemctl, '--system', '--no-pager', 'show', '--property=MainPID,InvocationID', '--', unit])
                self.assertEqual(0, properties.returncode, properties.stderr)
                manager = dict(line.split('=', 1) for line in properties.stdout.splitlines())
                self.assertEqual(ready['main_pid'], int(manager['MainPID']))
                invocation = manager['InvocationID']
                self.assertRegex(invocation, r'\A[0-9a-f]{32}\Z')
                self.assertNotEqual('0' * 32, invocation)
                result = await check(f"http://127.0.0.1:{ready['port']}/health", kernel_trace=True)
                fixture = json.loads(state.read_text(encoding='utf-8'))
                self.assertEqual(204, result['status'], result)
                self.assertIn('worker_pid', fixture, 'The probe never reached the shared socket.')
                self.assertGreater(fixture['socket_inode'], 0)
                self.assertEqual(
                    tuple(sorted((ready['main_pid'], fixture['worker_pid']))),
                    (result['identity'] or {}).get('pids'), result)
                boot = Path('/proc/sys/kernel/random/boot_id').read_text(encoding='ascii').strip().replace('-', '')
                self.assertTrue(re.fullmatch(r'[0-9a-f]{32}', boot))
                return result, fixture, {'unit': unit, 'boot_id': boot, 'invocation_id': invocation}
            finally:
                self.stop_fixture(systemctl, unit)

    async def test_shared_socket_identifies_worker_and_real_invocation_without_write_record(self):
        result, fixture, target = await self.run_fixture('single')
        self.assertEqual('Kernel TCP writes account for the complete final HTTP headers.', result['kernel_trace'], result)
        identity = result['identity']
        self.assertNotEqual(fixture['main_pid'], fixture['worker_pid'])
        self.assertEqual(fixture['worker_pid'], identity['sender_pid'], result)
        self.assertEqual(target['invocation_id'], identity['invocation_id'], result)
        self.assertEqual(target['unit'], identity['unit'], result)
        self.assertEqual(target['boot_id'], identity['boot_id'], result)
        self.assertEqual('The verified process wrote the TCP byte range of the final HTTP headers.',
                         identity['sender_evidence'], result)
        self.observation = f"Single writer | PID {identity['sender_pid']} | invocation {identity['invocation_id']}"

    async def test_split_headers_leave_the_writer_uncertain_with_a_real_shared_invocation(self):
        result, _, target = await self.run_fixture('split')
        self.assertEqual('The final HTTP headers span writes from multiple processes or sockets.',
                         result['kernel_trace'], result)
        identity = result['identity']
        self.assertIsNone(identity['sender_pid'], result)
        self.assertEqual(target['invocation_id'], identity['invocation_id'], result)
        self.assertIn(identity['sender_evidence'], {
            'No matching response-write record was retained for this request and socket.',
            'The request-specific journal lookup was unavailable.',
        })
        view = detail(result, target)
        self.assertNotIn('Response sender PID', view)
        self.assertIn('unverified', view['Identity evidence'])
        self.observation = f"Split headers | Writer uncertain | shared invocation {identity['invocation_id']}"


def run(stdout):
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(HTTPTraceVerification)
    cases = tuple(suite)
    result = unittest.TextTestRunner(stream=stdout, verbosity=1).run(suite)
    for case in cases:
        if observation := getattr(case, 'observation', None):
            print(observation, file=stdout)
    return 0 if result.wasSuccessful() and result.testsRun == 2 and not result.skipped else 1
