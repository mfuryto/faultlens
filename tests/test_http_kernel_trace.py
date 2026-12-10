"""The trace can identify a writer only after matching the final HTTP byte range."""

import asyncio
from contextlib import asynccontextmanager
import struct
import unittest
from unittest.mock import AsyncMock, Mock, patch

from faultlens.http_kernel_trace import (Capture, KernelEvidence, KernelWriter, kernel_capture, tcp_bytes_received,
                                         trace_program, writer_from_trace)
from faultlens.local_http import MAX_RESPONSE_HEADERS, check, response_status


def tx(start, end, *, pid=42, inode=9701, born=400_000_000, count=None, at=15):
    count = (end - start) & 0xffffffff if count is None else count
    return f'TX {inode} {pid} {born} {start} {end} {count} {at}'


class TraceRangeTests(unittest.TestCase):
    def evidence(self, *events, span=(0, 30), received=30):
        return writer_from_trace(['READY', *events, 'END'], span, received, 10, 30)

    def test_complete_response_from_one_writer(self):
        result = self.evidence(tx(110, 130), 'RX 130 30 21', tx(100, 110), 'RX 200 70 31')
        self.assertEqual(KernelWriter(42, 9701, 400_000_000), result.writer)

    def test_only_final_headers_are_attributed_across_sequence_wrap(self):
        result = self.evidence(
            tx(2**32 - 10, 0, pid=73), 'RX 0 10 18', tx(0, 25), 'RX 25 25 20',
            span=(10, 30), received=35)
        self.assertEqual(42, result.writer.pid)

    def test_missing_overlap_and_multisender_ranges_remain_uncertain(self):
        for writes, reason in [((tx(101, 130),), 'missing'),
                               ((tx(100, 115), tx(110, 130)), 'overlapping'),
                               ((tx(100, 110), tx(110, 130, pid=73)), 'multiple processes'),
                               ((tx(100, 130, count=20),), 'invalid range'),
                               ((tx(100, 129),), 'every byte')]:
            with self.subTest(writes=writes):
                result = self.evidence('RX 130 30 21', *writes)
                self.assertIsNone(result.writer)
                self.assertIn(reason, result.reason)

    def test_incomplete_receive_coverage_or_lost_capture_is_inconclusive(self):
        self.assertIsNone(self.evidence('RX 130 29 21', tx(100, 130)).writer)
        self.assertIsNone(self.evidence('RX 110 10 18', 'RX 131 20 21', tx(100, 130)).writer)
        self.assertIsNone(self.evidence('RX 130 30 21', tx(100, 130, at=9)).writer)
        self.assertIsNone(self.evidence('RX 130 30 21', tx(100, 130, at=500_000_031)).writer)
        self.assertIsNone(self.evidence('lost events', 'RX 130 30 21', tx(100, 130)).writer)
        self.assertIsNone(writer_from_trace(['READY', 'RX 130 30 21', tx(100, 130)], (0, 30), 30, 10, 30).writer)

    def test_program_has_fixed_loopback_filters_and_never_reads_the_message(self):
        program = trace_program(('127.0.0.1', 8080), ('127.0.0.1', 49200), 123, 9701, 9876)
        self.assertIn('skc_num == 8080', program)
        self.assertIn('ns.inum == 9876', program)
        self.assertIn('i_ino == 9701', program)
        self.assertIn('kretfunc:tcp_recvmsg /pid == 123', program)
        self.assertIn('interval:s:5 { exit(); }', program)
        self.assertIn('skc_v6_daddr', program)
        self.assertNotIn('args.msg', program)
        self.assertIn('skc_v6_rcv_saddr', trace_program(('::1', 8080), ('::1', 49200), 1, 2, 3))
        with self.assertRaises(ValueError):
            trace_program(('192.0.2.1', 8080), ('127.0.0.1', 49200), 1, 2, 3)

    def test_tcp_info_is_bounded_and_uses_native_receive_counter(self):
        sock = Mock()
        sock.getsockopt.return_value = bytes(128) + struct.pack('=Q', 50)
        self.assertEqual(50, tcp_bytes_received(sock))
        sock.getsockopt.return_value = bytes(104)
        with self.assertRaises(ValueError):
            tcp_bytes_received(sock)

    def test_bpftrace_020_resolves_socket_inode_in_both_probes(self):
        program = trace_program(('127.0.0.1', 8080), ('127.0.0.1', 49200), 123, 9701, 9876)
        for probe in ('kretfunc:tcp_sendmsg_locked', 'kretfunc:tcp_recvmsg'):
            with self.subTest(probe=probe):
                body = program.split(probe, 1)[1].split('\n}\n', 1)[0]
                self.assertIn('if ((uint64)$socket != 0)', body)
                self.assertIn('if ((uint64)$file != 0)', body)
                self.assertIn('$inode = (struct inode *)$file->f_inode;', body)
                self.assertRegex(body, r'if \(\(uint64\)\$inode != 0[^\n]*\) \{')
                self.assertIn('$inode->i_ino', body)
                self.assertNotIn('->f_inode->i_ino', body)


class CaptureTests(unittest.IsolatedAsyncioTestCase):
    def stream(self, data):
        stream = asyncio.StreamReader()
        stream.feed_data(data)
        stream.feed_eof()
        return stream

    async def test_bpftrace_020_shutdown_output_preserves_writer_evidence(self):
        for writes, writer in (
            (b'TX 9701 42 400000000 100 130 30 15\n', KernelWriter(42, 9701, 400000000)),
            (b'TX 9701 42 400000000 100 110 10 15\nTX 9701 43 500000000 110 130 20 16\n', None),
        ):
            with self.subTest(writer=writer):
                process = Mock(returncode=0, stdout=self.stream(
                    b'READY\n' + writes + b'RX 130 30 21\nEND\n\n\n@ready: 0\n\n'), stderr=self.stream(b''))
                evidence = await Capture(process).finish((0, 30), 30, 10, 30)
                self.assertEqual(writer, evidence.writer)
                if writer is None:
                    self.assertIn('multiple processes', evidence.reason)

    async def test_unknown_output_after_end_or_missing_end_rejects_writer(self):
        for suffix in (b'\n@ready: 0\n', b'END\n\nLost 2 events\n', b'END\n@ready: 1\n',
                       b'END\nEND\n', b'END\n@ready: 0\n@ready: 0\n', b'END\nRX 130 30 21\n'):
            with self.subTest(suffix=suffix):
                process = Mock(returncode=0, stdout=self.stream(
                    b'READY\nTX 9701 42 400000000 100 130 30 15\nRX 130 30 21\n' + suffix), stderr=self.stream(b''))
                evidence = await Capture(process).finish((0, 30), 30, 10, 30)
                self.assertIsNone(evidence.writer)
                self.assertIn('complete record', evidence.reason)

    async def test_native_trace_errors_or_dropped_events_never_identify_a_writer(self):
        process = Mock(returncode=0, stdout=self.stream(b'READY\nRX 130 30 21\nTX 9701 42 400000000 100 130 30 15\nEND\n'),
                       stderr=self.stream(b'Lost 2 events\n'))
        capture = Capture(process)
        evidence = await capture.finish((0, 30), 30, 10, 30)
        self.assertIsNone(evidence.writer)
        self.assertIn('lost events', evidence.reason)

    async def test_disabled_capture_does_not_find_or_run_the_tracer(self):
        with patch('faultlens.http_kernel_trace.trusted_tool') as tool:
            async with kernel_capture(Mock(), enabled=False) as capture:
                self.assertIsNone(capture)
        tool.assert_not_called()

    async def test_tracer_is_stopped_on_cancellation_after_readiness(self):
        writer = Mock()
        sock = Mock()
        writer.get_extra_info.side_effect = {
            'sockname': ('127.0.0.1', 49200), 'peername': ('127.0.0.1', 8080), 'socket': sock}.__getitem__
        process = Mock(returncode=None, stdout=self.stream(b'READY\nEND\n'), stderr=self.stream(b''))
        ready = asyncio.Event()

        async def capture_until_cancelled():
            async with kernel_capture(writer, enabled=True):
                ready.set()
                await asyncio.Event().wait()

        with patch('faultlens.http_kernel_trace.trusted_tool', return_value='/usr/bin/bpftrace'), patch(
            'faultlens.http_kernel_trace.trace_program', return_value='fixed program'
        ), patch('faultlens.http_kernel_trace.os.fstat', return_value=Mock(st_ino=1)), patch(
            'faultlens.http_kernel_trace.asyncio.create_subprocess_exec', new_callable=AsyncMock, return_value=process
        ), patch('faultlens.http_kernel_trace.stop', new_callable=AsyncMock) as stop:
            task = asyncio.create_task(capture_until_cancelled())
            await ready.wait()
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        stop.assert_awaited_once_with(process)

    async def test_missing_trace_still_performs_one_http_check(self):
        reader = self.stream(b'HTTP/1.1 204 No Content\r\n\r\n')
        writer = Mock()
        writer.drain = AsyncMock()

        @asynccontextmanager
        async def unavailable(writer, enabled):
            self.assertTrue(enabled)
            yield KernelEvidence('Kernel tracing was unavailable.')

        with patch('faultlens.http_kernel_trace.kernel_capture', unavailable), patch(
            'faultlens.local_http.asyncio.open_connection', new_callable=AsyncMock, return_value=(reader, writer)
        ):
            result = await check('http://localhost:8080/health', kernel_trace=True)
        self.assertEqual(204, result['status'])
        self.assertIn('unavailable', result['kernel_trace'])
        writer.write.assert_called_once()
        writer.close.assert_called_once()

    async def test_response_range_excludes_informational_headers(self):
        interim = b'HTTP/1.1 103 Early Hints\r\n\r\n'
        final = b'HTTP/1.1 204 No Content\r\n\r\n'
        reader = asyncio.StreamReader(limit=MAX_RESPONSE_HEADERS)
        reader.feed_data(interim + final)
        self.assertEqual((204, (len(interim), len(interim + final))), await response_status(reader))

    async def test_terminal_tracing_requires_the_explicit_trace_action(self):
        from textual.widgets import Collapsible, Input, Static
        from faultlens.textual_app import DetailDialog, FaultlensApp, LocalHttpDialog
        from faultlens.workspace import Entry

        app = FaultlensApp(initial_collect=False)
        endpoint = 'http://localhost:8080/health'
        target = {'unit': 'worker.service', 'invocation_id': 'a' * 32, 'boot_id': 'b' * 32}
        identity = dict(target, pid=None, pids=(42, 56), manager_confirmed=True, sender_pid=None,
                        reason='All reported socket owners matched one invocation.')
        result = {'endpoint': endpoint, 'status': 204, 'checked_at_us': 1_760_000_000_000_000,
                  'identity': identity, 'kernel_trace': 'The local kernel denied tracing.'}
        timed_out = dict(result, status=None, state='timeout', identity=None, kernel_trace=None)
        with patch('faultlens.local_http.check', new_callable=AsyncMock, side_effect=(result, timed_out)) as probe:
            async with app.run_test(size=(80, 24)) as pilot:
                entry = Entry(('Application response',), {}, navigation={'local_http_check': target})
                await app.push_screen(DetailDialog(entry, {}))
                await pilot.pause()
                await pilot.click('#local-http-check')
                await pilot.pause()
                dialog = app.screen
                self.assertIsInstance(dialog, LocalHttpDialog)
                evidence = dialog.query_one('#http-evidence', Collapsible)
                self.assertFalse(evidence.display)
                dialog.query_one('#http-endpoint', Input).value = endpoint
                probe.assert_not_awaited()
                await pilot.click('#run-http-trace')
                await pilot.pause()
                probe.assert_awaited_once_with(endpoint, kernel_trace=True)
                rendered = str(dialog.query_one('#http-result', Static).render())
                labels = ('HTTP response', 'Systemd invocation', 'Writer and uncertainty')
                self.assertEqual(list(labels), [line.split('  ', 1)[0] for line in rendered.splitlines()])
                self.assertIn('HTTP 204', rendered.splitlines()[0])
                self.assertIn(target['invocation_id'], rendered.splitlines()[1])
                self.assertIn('Response writer unverified.', rendered.splitlines()[2])
                self.assertTrue(evidence.display)
                self.assertTrue(evidence.collapsed)
                await pilot.click('#http-evidence CollapsibleTitle')
                await pilot.pause()
                self.assertFalse(evidence.collapsed)
                self.assertIn('The local kernel denied tracing.',
                              str(dialog.query_one('#http-evidence-text', Static).render()))
                await pilot.click('#run-http-trace')
                await pilot.pause()
                self.assertEqual(2, probe.await_count)
                self.assertTrue(evidence.collapsed)
                rendered = str(dialog.query_one('#http-result', Static).render())
                self.assertIn('No usable response', rendered.splitlines()[0])
                self.assertIn('Unverified', rendered.splitlines()[1])
                self.assertNotIn(target['invocation_id'], rendered)
