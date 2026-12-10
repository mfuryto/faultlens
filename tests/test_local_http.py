"""A local check sends one explicit request and retains only its HTTP outcome."""

import asyncio
import errno
import os
import re
import socket
import unittest
from unittest.mock import AsyncMock, Mock, patch

from faultlens.local_http import MAX_RESPONSE_HEADERS, check, detail, parse_endpoint, summary

PROBE_TOKEN = 'a' * 32


class EndpointTests(unittest.TestCase):
    def test_literals_and_localhost_resolve_to_fixed_numeric_destinations(self):
        endpoint = parse_endpoint('http://localhost:8080/ready?format=json')
        self.assertEqual(('127.0.0.1', 8080, 'localhost:8080', '/ready?format=json', socket.AF_INET),
                         (endpoint.address, endpoint.port, endpoint.authority, endpoint.target, endpoint.family))
        endpoint = parse_endpoint('http://[::1]/')
        self.assertEqual(('::1', 80, '[::1]', '/', socket.AF_INET6),
                         (endpoint.address, endpoint.port, endpoint.authority, endpoint.target, endpoint.family))
        self.assertEqual('/?mode=check', parse_endpoint('http://127.1.2.3?mode=check').target)

    def test_remote_ambiguous_and_injected_endpoints_are_rejected(self):
        for url in ('http://192.0.2.1/', 'http://external.test/', 'http://localhost.external.test/',
                    'http://127.1/', 'http://2130706433/', 'http://0.0.0.0/', 'http://[::]/',
                    'http://[::ffff:127.0.0.1]/', 'http://[::1%25eth0]/', 'http://[::1]extra/',
                    'http://user@localhost/', 'http://localhost:/', 'http://localhost:0/',
                    'http://localhost:65536/', 'http://localhost/#fragment', 'http://localhost/\r\nHost:test',
                    'http://localhost/has space', 'http://localhost//external.test', 'https://localhost/',
                    'http://localhost/bad%escape', ' http://localhost/', 'http://localhost/' + 'x' * 2048):
            with self.subTest(url=url), self.assertRaises(ValueError):
                parse_endpoint(url)


class SummaryTests(unittest.TestCase):
    def test_confirmed_writer_and_shared_owners_show_the_basis_for_attribution(self):
        target = {'unit': 'worker.service', 'invocation_id': 'a' * 32, 'boot_id': 'b' * 32}
        observed = dict(target, manager_confirmed=True, pids=(42, 56))
        for sender, basis, certainty in ((42, 'verified writer', 'Writer confirmed (PID 42).'),
                                         (None, 'socket ownership', 'Response writer unverified.')):
            with self.subTest(sender=sender):
                result = {'status': 204, 'identity': dict(observed, sender_pid=sender)}
                rows = list(summary(result, target).items())
                self.assertEqual([
                    ('HTTP response', 'Endpoint answered · HTTP 204 (success)'),
                    ('Systemd invocation', f"worker.service / {target['invocation_id']} ({basis}) · Same invocation"),
                    ('Writer and uncertainty', certainty),
                ], rows)

    def test_server_error_still_counts_as_a_response_from_a_different_invocation(self):
        target = {'unit': 'worker.service', 'invocation_id': 'a' * 32, 'boot_id': 'b' * 32}
        observed = dict(target, invocation_id='c' * 32, manager_confirmed=True, sender_pid=42)
        view = summary({'status': 503, 'identity': observed}, target)
        self.assertIn('HTTP 503 (server error)', view['HTTP response'])
        self.assertIn('Different invocation', view['Systemd invocation'])
        self.assertIn(observed['invocation_id'], view['Systemd invocation'])
        self.assertNotIn(target['invocation_id'], view['Systemd invocation'])
        view = summary({'status': 503, 'identity': dict(observed, boot_id=None)}, target)
        self.assertIn('Link to the selected invocation is unverified.', view['Writer and uncertainty'])

    def test_proxy_response_does_not_confirm_the_selected_services_response(self):
        target = {'unit': 'worker.service', 'invocation_id': 'a' * 32, 'boot_id': 'b' * 32}
        observed = dict(target, unit='proxy.service', invocation_id='c' * 32, manager_confirmed=True, sender_pid=42)
        view = summary({'status': 204, 'identity': observed}, target)
        self.assertIn('proxy.service', view['Systemd invocation'])
        self.assertIn('Different service', view['Systemd invocation'])
        self.assertIn('The selected service’s response is unverified.', view['Writer and uncertainty'])

    def test_missing_response_or_attribution_does_not_inherit_the_selected_invocation(self):
        target = {'unit': 'worker.service', 'invocation_id': 'a' * 32}
        view = summary({'status': None, 'state': 'timeout'}, target)
        self.assertEqual('No usable response', view['HTTP response'])
        self.assertEqual('Unverified', view['Systemd invocation'])
        self.assertEqual('The check timed out.', view['Writer and uncertainty'])
        view = summary({'status': 204, 'identity': dict(target, manager_confirmed=False)}, target)
        self.assertEqual('Unverified', view['Systemd invocation'])
        self.assertEqual('Response writer unverified.', view['Writer and uncertainty'])


class LocalHttpTests(unittest.IsolatedAsyncioTestCase):
    def fake_connection(self, payload, *, eof=True):
        reader = asyncio.StreamReader(limit=MAX_RESPONSE_HEADERS)
        reader.feed_data(payload)
        if eof:
            reader.feed_eof()
        writer = Mock()
        writer.drain = AsyncMock()
        return reader, writer

    async def test_one_get_to_the_exact_numeric_destination_and_no_redirect(self):
        response = b'HTTP/1.1 302 Found\r\nLocation: http://external.test/\r\n\r\nprivate body'
        reader, writer = self.fake_connection(response)
        with patch('faultlens.local_http.asyncio.open_connection', new_callable=AsyncMock,
                   return_value=(reader, writer)) as connect, patch('faultlens.local_http.token_hex', return_value=PROBE_TOKEN):
            result = await check('http://localhost:8080/ready?mode=full')
        connect.assert_awaited_once_with('127.0.0.1', 8080, family=socket.AF_INET,
                                         flags=socket.AI_NUMERICHOST, limit=MAX_RESPONSE_HEADERS)
        writer.write.assert_called_once_with(
            f'GET /ready?mode=full HTTP/1.1\r\nHost: localhost:8080\r\nX-FaultLens-Probe-ID: {PROBE_TOKEN}\r\n'
            'Connection: keep-alive\r\n\r\n'.encode())
        writer.close.assert_called_once()
        self.assertEqual(302, result['status'])
        self.assertNotIn('external.test', str(result))
        self.assertNotIn('private body', str(result))
        self.assertNotIn(PROBE_TOKEN, str(result))
        self.assertIn('unverified', detail(result)['HTTP result'])

    async def test_status_requires_final_complete_http_headers(self):
        cases = (
            (b'HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n', 'response', 204),
            (b'HTTP/1.1 503 Unavailable\r\n\r\n', 'response', 503),
            (b'HTTP/1.1 101 Switching Protocols\r\n\r\n', 'response', 101),
            (b'HTTP/1.1 103 Early Hints\r\n\r\n', 'invalid_response', None),
            (b'HTTP/1.1 200 OK\r\n', 'invalid_response', None),
            (b'HTTP/1.1 200 OK\r\nnot a field\r\n\r\n', 'invalid_response', None),
            (b'SSH-2.0-example\r\n\r\n', 'invalid_response', None),
            (b'HTTP/1.1 200 OK\r\nX-Test: ' + b'x' * MAX_RESPONSE_HEADERS + b'\r\n\r\n', 'header_limit', None),
        )
        for payload, state, status in cases:
            with self.subTest(state=state, status=status):
                reader, writer = self.fake_connection(payload)
                with patch('faultlens.local_http.asyncio.open_connection', new_callable=AsyncMock,
                           return_value=(reader, writer)):
                    result = await check('http://[::1]:8080/health')
                self.assertEqual((state, status), (result['state'], result['status']))
                writer.close.assert_called_once()

    async def test_success_traces_the_actual_server_and_client_ports_before_closing(self):
        reader, writer = self.fake_connection(b'HTTP/1.1 204 No Content\r\n\r\n')
        writer.get_extra_info.side_effect = {'peername': ('::1', 8080, 0, 0),
                                             'sockname': ('::1', 49200, 0, 0)}.__getitem__
        evidence = {'unit': 'worker.service', 'invocation_id': 'a' * 32}

        def trace(server, client, *, probe):
            writer.close.assert_not_called()
            return evidence

        with patch('faultlens.local_http.asyncio.open_connection', new_callable=AsyncMock,
                   return_value=(reader, writer)), patch('faultlens.http_identity.trace', side_effect=trace) as observe, patch(
            'faultlens.local_http.asyncio.to_thread', new_callable=AsyncMock, side_effect=lambda fn, *args, **kw: fn(*args, **kw)
        ):
            result = await check('http://[::1]:8080/health')
        observe.assert_called_once()
        self.assertEqual((('::1', 8080), ('::1', 49200)), observe.call_args.args)
        probe = observe.call_args.kwargs['probe']
        self.assertEqual(204, probe.status)
        self.assertLessEqual(probe.sent_us, probe.received_us)
        self.assertIn(f'X-FaultLens-Probe-ID: {probe.token}\r\n'.encode(), writer.write.call_args.args[0])
        self.assertEqual((204, evidence), (result['status'], result['identity']))
        writer.close.assert_called_once()

    async def test_timeout_and_permission_denial_keep_health_unverified(self):
        reader, writer = self.fake_connection(b'HTTP/1.1 200 ', eof=False)
        with patch('faultlens.local_http.TIMEOUT_SECONDS', 0.01), patch(
            'faultlens.local_http.asyncio.open_connection', new_callable=AsyncMock, return_value=(reader, writer)
        ):
            result = await check('http://127.0.0.1/health')
        self.assertEqual('timeout', result['state'])
        self.assertIsNone(result['identity'])
        self.assertIn('unverified', detail(result)['HTTP result'])
        writer.close.assert_called_once()
        with patch('faultlens.local_http.asyncio.open_connection', new_callable=AsyncMock, side_effect=PermissionError):
            result = await check('http://127.0.0.1/health')
        self.assertEqual('denied', result['state'])

    async def test_cancelling_an_active_check_closes_the_connection(self):
        reader, writer = self.fake_connection(b'', eof=False)
        with patch('faultlens.local_http.asyncio.open_connection', new_callable=AsyncMock,
                   return_value=(reader, writer)):
            task = asyncio.create_task(check('http://127.0.0.1/health'))
            await asyncio.sleep(0)
            writer.write.assert_called_once()
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        writer.close.assert_called_once()

    async def test_invalid_endpoint_never_connects(self):
        with patch('faultlens.local_http.asyncio.open_connection', new_callable=AsyncMock) as connect:
            with self.assertRaises(ValueError):
                await check('http://localhost@external.test/health')
        connect.assert_not_awaited()


class LocalHttpLoopbackTests(unittest.IsolatedAsyncioTestCase):
    async def listen(self, respond, family=socket.AF_INET):
        listener = None
        try:
            listener = socket.socket(family, socket.SOCK_STREAM)
            if family == socket.AF_INET6:
                listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            listener.bind(('127.0.0.1' if family == socket.AF_INET else '::ffff:127.0.0.1', 0))
            return await asyncio.start_server(respond, sock=listener)
        except OSError as error:
            if listener is not None:
                listener.close()
            if (isinstance(error, PermissionError)
                    or error.errno in {errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL, errno.ENOPROTOOPT}):
                self.skipTest('Required loopback sockets are unavailable in this environment.')
            raise

    async def test_request_against_an_ephemeral_loopback_server(self):
        requests = []

        async def respond(reader, writer):
            try:
                requests.append(await reader.readuntil(b'\r\n\r\n'))
                writer.write(b'HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n')
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        server = await self.listen(respond)
        async with server:
            port = server.sockets[0].getsockname()[1]
            result = await check(f'http://localhost:{port}/health')
        self.assertEqual(('response', 204), (result['state'], result['status']))
        self.assertEqual(1, len(requests))
        self.assertRegex(requests[0], re.compile(
            rf'\AGET /health HTTP/1\.1\r\nHost: localhost:{port}\r\nX-FaultLens-Probe-ID: [0-9a-f]{{32}}\r\n'
            r'Connection: keep-alive\r\n\r\n\Z'.encode()))

    async def test_dual_stack_socket_owner_with_systemd_fixture(self):
        from faultlens.commands import CommandRunner, Result, trusted_tool
        from faultlens.linux import LinuxSources

        if not trusted_tool('ss'):
            self.skipTest('No trusted ss executable in this environment.')
        pid = os.getpid()
        unit = 'local-test.service'
        group = '/system.slice/' + unit
        invocation = 'a' * 32
        runner = CommandRunner()
        properties = (f'Id={unit}\nActiveState=active\nControlGroup={group}\n'
                      f'MainPID={pid}\nInvocationID={invocation}\nInactiveExitTimestampMonotonic=100000\n'
                      'ExecMainStartTimestampMonotonic=100000\n')
        runner.read_http_service = Mock(return_value=Result('completed', properties, 0))
        sources = LinuxSources()
        native_read = sources.read
        done = asyncio.Event()

        def read(path, limit):
            return f'0::{group}\n' if path == f'/proc/{pid}/cgroup' else native_read(path, limit)

        sources.read = read

        async def respond(reader, writer):
            try:
                await reader.readuntil(b'\r\n\r\n')
                writer.write(b'HTTP/1.1 204 No Content\r\n\r\n')
                await writer.drain()
                await reader.read()
            finally:
                writer.close()
                await writer.wait_closed()
                done.set()

        server = await self.listen(respond, socket.AF_INET6)
        async with server:
            port = server.sockets[0].getsockname()[1]
            with patch('faultlens.http_identity.CommandRunner', return_value=runner), patch(
                'faultlens.http_identity.LinuxSources', return_value=sources
            ):
                result = await check(f'http://127.0.0.1:{port}/health')
            await asyncio.wait_for(done.wait(), 2)
        self.assertEqual(204, result['status'])
        self.assertEqual((unit, pid, invocation),
                         (result['identity']['unit'], result['identity']['pid'], result['identity']['invocation_id']))

    async def test_http_worker_has_a_real_process_chain_to_its_main_pid(self):
        await self.check_worker_process(shared=False)

    async def test_shared_live_socket_links_two_processes_to_the_same_invocation(self):
        await self.check_worker_process(shared=True)

    async def test_request_record_identifies_actual_writer_of_shared_live_socket(self):
        await self.check_worker_process(shared=True, journal_writer=True)

    async def check_worker_process(self, shared, journal_writer=False):
        import json
        import sys
        from tempfile import TemporaryFile
        import time
        from faultlens.commands import CommandRunner, Result, trusted_tool
        from faultlens.linux import LinuxSources
        from faultlens.processes import process_relationship

        if not trusted_tool('ss'):
            self.skipTest('No trusted ss executable in this environment.')
        try:
            listener = socket.create_server(('127.0.0.1', 0))
        except PermissionError:
            self.skipTest('Required loopback sockets are unavailable in this environment.')
        program = """import json, os, socket, subprocess, sys, time
with socket.socket(fileno=int(sys.argv[1])) as listener:
    client, _ = listener.accept()
    with client, client.makefile('rb') as reader:
        token = ''
        for line in reader:
            if line == b'\\r\\n':
                break
            if line.startswith(b'X-FaultLens-Probe-ID: '):
                token = line.split(b':', 1)[1].strip().decode('ascii')
        holder = None
        if sys.argv[2] == 'shared':
            holder = subprocess.Popen([sys.executable, '-I', '-c', 'import sys; sys.stdin.buffer.read()'],
                                      stdin=subprocess.PIPE, pass_fds=(client.fileno(),))
            print(holder.pid, flush=True)
        try:
            client.sendall(b'HTTP/1.1 204 No Content\\r\\n\\r\\n')
            if sys.argv[3]:
                record = {'_PID': str(os.getpid()), 'FAULTLENS_HTTP_PROBE_ID': token,
                          'FAULTLENS_HTTP_RESPONSE_WRITTEN': '1',
                          'FAULTLENS_HTTP_SOCKET_INODE': str(os.fstat(client.fileno()).st_ino),
                          'HTTP_RESPONSE_STATUS_CODE': '204',
                          '__MONOTONIC_TIMESTAMP': str(time.monotonic_ns() // 1000)}
                os.write(int(sys.argv[3]), json.dumps(record).encode('ascii'))
            reader.read()
        finally:
            if holder is not None:
                holder.stdin.close()
                holder.wait(timeout=2)
"""
        started = max(1, time.monotonic_ns() // 1000 - 1_000_000)
        record_file = TemporaryFile() if journal_writer else None
        if record_file:
            self.addCleanup(record_file.close)
        with listener:
            port = listener.getsockname()[1]
            fd = listener.fileno()
            inherited = (fd, record_file.fileno()) if record_file else (fd,)
            worker = await asyncio.create_subprocess_exec(
                sys.executable, '-I', '-c', program, str(fd), 'shared' if shared else 'single',
                str(record_file.fileno()) if record_file else '', pass_fds=inherited, stdout=asyncio.subprocess.PIPE)
        unit = 'local-worker-test.service'
        group = '/system.slice/' + unit
        invocation = 'a' * 32
        main = os.getpid()
        properties = (f'Id={unit}\nActiveState=active\nControlGroup={group}\nMainPID={main}\nInvocationID={invocation}\n'
                      f'InactiveExitTimestampMonotonic={started}\nExecMainStartTimestampMonotonic={started}\n')
        runner = CommandRunner()
        runner.read_http_service = Mock(return_value=Result('completed', properties, 0))
        runner.read_http_worker_identity = Mock(return_value=Result('completed', '', 0))

        def read_response_record(token, boot):
            if not record_file:
                return Result('completed', '', 0)
            record = os.pread(record_file.fileno(), 4096, 0)
            until = time.monotonic() + 0.1
            while not record and time.monotonic() < until:
                time.sleep(0.005)
                record = os.pread(record_file.fileno(), 4096, 0)
            record = json.loads(record)
            if record['FAULTLENS_HTTP_PROBE_ID'] != token:
                return Result('completed', '', 0)
            record.update(_BOOT_ID=boot, _TRANSPORT='journal', _SYSTEMD_UNIT=unit,
                          _SYSTEMD_CGROUP=group, _SYSTEMD_INVOCATION_ID=invocation)
            return Result('completed', json.dumps(record), 0)

        runner.read_http_response_writer = Mock(side_effect=read_response_record)
        sources = LinuxSources()
        native_read = sources.read

        def read(path, limit):
            if path in {f'/proc/{main}/cgroup', f'/proc/{worker.pid}/cgroup'}:
                return f'0::{group}\n'
            if shared and path.endswith('/cgroup'):
                pid = int(path.split('/')[2])
                parent, _ = process_relationship(native_read(f'/proc/{pid}/stat', 4096), pid)
                if parent == worker.pid:
                    return f'0::{group}\n'
            return native_read(path, limit)

        sources.read = read
        try:
            with patch('faultlens.http_identity.CommandRunner', return_value=runner), patch(
                'faultlens.http_identity.LinuxSources', return_value=sources
            ):
                result = await check(f'http://127.0.0.1:{port}/health')
            self.assertEqual(0, await asyncio.wait_for(worker.wait(), 2))
            self.assertEqual(204, result['status'])
            self.assertEqual((unit, invocation), (result['identity']['unit'], result['identity']['invocation_id']))
            if shared:
                other_pid = int(await worker.stdout.readline())
                self.assertEqual(tuple(sorted((worker.pid, other_pid))), result['identity']['pids'])
                self.assertIsNone(result['identity']['pid'])
                self.assertEqual(worker.pid if journal_writer else None, result['identity']['sender_pid'])
            else:
                self.assertEqual(worker.pid, result['identity']['pid'])
                self.assertIn('ancestry', result['identity']['reason'])
        finally:
            if worker.returncode is None:
                worker.kill()
                await worker.wait()
