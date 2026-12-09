"""Short-lived TCP sequence evidence for an explicitly requested HTTP check."""

import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass
from ipaddress import ip_address
import os
import re
import socket
import struct
import sys
from textwrap import indent

from .commands import ENVIRONMENT, trusted_tool
from .ui_collection import stop

MAX_TRACE_OUTPUT = 16_384
STARTUP_SECONDS = 1.5
RETURN_GRACE_SECONDS = 0.025
SEQUENCE_MASK = (1 << 32) - 1
TCP_INFO_BYTES_RECEIVED = 128  # Linux UAPI struct tcp_info, native-endian u64.


@dataclass(frozen=True)
class KernelWriter:
    pid: int
    inode: int
    start_boottime_ns: int


@dataclass(frozen=True)
class KernelEvidence:
    reason: str
    writer: KernelWriter | None = None


def tcp_bytes_received(sock):
    data = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, TCP_INFO_BYTES_RECEIVED + 8)
    if len(data) < TCP_INFO_BYTES_RECEIVED + 8:
        raise ValueError('The local kernel does not expose TCP receive counters')
    return struct.unpack_from('=Q', data, TCP_INFO_BYTES_RECEIVED)[0]


def address_filter(address, field):
    ip = ip_address(address)
    if ip.version == 4:
        ipv6 = ip_address('::ffff:' + str(ip))
    else:
        ipv6 = ip
    match = ' && '.join(
        f'$sk->__sk_common.skc_v6_{field[4:]}.in6_u.u6_addr32[{index}] == {word}'
        for index, word in enumerate(struct.unpack('=4I', ipv6.packed)))
    if ip.version == 4:
        number = int.from_bytes(ip.packed, sys.byteorder)
        return f'(($family == 2 && $sk->__sk_common.{field} == {number}) || ($family == 10 && {match}))'
    return f'($family == 10 && {match})'


def trace_program(server, client, client_pid, client_inode, namespace):
    """Generate only numeric endpoint filters and a fixed payload-free program."""
    def port(value):
        if type(value) is not int or not 0 < value < 65536:
            raise ValueError('Invalid trace port')
        return value

    if any(type(value) is not int or not 0 < value < 2**64 for value in (client_pid, client_inode, namespace)):
        raise ValueError('Invalid trace identity')
    for address, _ in (server, client):
        if not ip_address(address).is_loopback:
            raise ValueError('The trace requires loopback addresses')
    match = (f'$sk->__sk_common.skc_num == {port(server[1])} && '
             f'$sk->__sk_common.skc_dport == {socket.htons(port(client[1]))} && '
             f'$sk->__sk_common.skc_net.net->ns.inum == {namespace} && '
             f'{address_filter(server[0], "skc_rcv_saddr")} && {address_filter(client[0], "skc_daddr")}')
    # Explicitly request the complete inode type from BTF and use integer null
    # checks for bpftrace versions that reject pointers as logical operands.
    socket_inode = '''$socket = $sk->sk_socket;
$inode = (struct inode *)0;
if ((uint64)$socket != 0) {
  $file = $socket->file;
  if ((uint64)$file != 0) {
    $inode = (struct inode *)$file->f_inode;
  }
}'''
    return f'''
kfunc:tcp_sendmsg_locked {{
  $sk = args.sk;
  $family = $sk->__sk_common.skc_family;
  if ({match}) {{
    @sequence[tid] = (uint64)((struct tcp_sock *)$sk)->write_seq + 1;
  }}
}}
kretfunc:tcp_sendmsg_locked /@sequence[tid]/ {{
  $sk = args.sk;
  $family = $sk->__sk_common.skc_family;
  if ({match}) {{
    $start = @sequence[tid] - 1;
    delete(@sequence[tid]);
    if (retval > 0) {{
{indent(socket_inode, '      ')}
      if ((uint64)$inode != 0) {{
        printf("TX %llu %u %llu %u %u %llu %llu\\n", $inode->i_ino, pid,
          ((struct task_struct *)curtask)->group_leader->start_boottime,
          (uint32)$start, ((struct tcp_sock *)$sk)->write_seq,
          (uint64)retval, nsecs(monotonic));
      }}
    }}
  }}
}}
kretfunc:tcp_recvmsg /pid == {client_pid} && retval > 0/ {{
  $sk = args.sk;
{indent(socket_inode, '  ')}
  if ((uint64)$inode != 0 && $inode->i_ino == {client_inode}) {{
    printf("RX %u %llu %llu\\n", ((struct tcp_sock *)$sk)->copied_seq, (uint64)retval, nsecs(monotonic));
  }}
}}
interval:ms:50 /!@ready/ {{ @ready = 1; printf("READY\\n"); }}
interval:s:5 {{ exit(); }}
END {{ clear(@sequence); clear(@ready); printf("END\\n"); }}
'''


def writer_from_trace(lines, header_span, bytes_received, sent_ns, received_ns):
    """Match the final HTTP header byte range to complete, unambiguous TCP writes."""
    incomplete = KernelEvidence('The kernel trace did not finish with a complete record.')
    if lines.count('READY') != 1 or lines.count('END') != 1:
        return incomplete
    end = lines.index('END')
    # bpftrace 0.20 prints blank lines and may dump the zeroed scalar @ready
    # after the END probe. Any other trailing record makes the capture suspect.
    trailer = [line for line in lines[end + 1:] if line]
    if trailer not in ([], ['@ready: 0']):
        return incomplete
    records = lines[:end]
    if 'READY' not in records:
        return incomplete
    reads, writes = [], []
    for line in records:
        kind, _, fields = line.partition(' ')
        if line == 'READY':
            continue
        if (kind not in {'RX', 'TX'} or len(fields.split()) != (3 if kind == 'RX' else 7)
                or not re.fullmatch(r'[0-9]{1,20}(?: [0-9]{1,20})*', fields)):
            return KernelEvidence('The kernel trace contained unsupported or incomplete events.')
        values = tuple(map(int, fields.split()))
        if any(value >= 2**64 for value in values):
            return KernelEvidence('The kernel trace contained an invalid counter.')
        if kind == 'RX':
            sequence, length, stamp = values
            if not sent_ns <= stamp <= received_ns:
                continue
            if not 0 <= sequence <= SEQUENCE_MASK or not 0 < length <= bytes_received:
                return KernelEvidence('The kernel trace contained an invalid receive range.')
            reads.append((stamp, sequence, length))
        else:
            writes.append(values)

    if not reads or not 0 < bytes_received < 2**31:
        return KernelEvidence('The kernel trace did not cover the bytes received for the HTTP response.')
    reads.sort()
    _, first_end, first_length = reads[0]
    first_sequence = (first_end - first_length) & SEQUENCE_MASK
    offset = 0
    for _, end, length in reads:
        offset += length
        if (end - first_sequence) & SEQUENCE_MASK != offset:
            return KernelEvidence('The kernel trace has a gap in the receive sequence.')
    header_start, header_end = header_span
    if offset != bytes_received or not 0 <= header_start < header_end <= offset:
        return KernelEvidence('The kernel trace did not cover the complete HTTP response header range.')

    covered = []
    for inode, pid, born, start, end, length, stamp in writes:
        # A send can return just after the client receives bytes it already queued.
        if not sent_ns <= stamp <= received_ns + 500_000_000:
            continue
        if (not 0 < pid < 2**31 or not inode or not born or start > SEQUENCE_MASK or end > SEQUENCE_MASK
                or not 0 < length < 2**31 or ((end - start) & SEQUENCE_MASK) != length):
            return KernelEvidence('A kernel write overlapped another operation or had an invalid range.')
        position = ((start - first_sequence + 2**31) & SEQUENCE_MASK) - 2**31
        lower, upper = max(header_start, position), min(header_end, position + length)
        if lower < upper:
            covered.append((lower, upper, KernelWriter(pid, inode, born)))
    cursor = header_start
    senders = set()
    for lower, upper, sender in sorted(covered, key=lambda row: row[:2]):
        if lower != cursor:
            return KernelEvidence('The final HTTP headers have missing or overlapping kernel writes.')
        cursor = upper
        senders.add(sender)
    if cursor != header_end:
        return KernelEvidence('The kernel trace did not account for every byte of the final HTTP headers.')
    if len(senders) != 1:
        return KernelEvidence('The final HTTP headers span writes from multiple processes or sockets.')
    return KernelEvidence('Kernel TCP writes account for the complete final HTTP headers.', senders.pop())


class Capture:
    def __init__(self, process):
        self.process = process
        self.ready = asyncio.Event()
        self.lines = []
        self.error = False
        self.tasks = [asyncio.create_task(self.read(process.stdout, True)),
                      asyncio.create_task(self.read(process.stderr, False))]

    async def read(self, stream, output):
        size = 0
        try:
            while chunk := await stream.readline():
                size += len(chunk)
                if size > MAX_TRACE_OUTPUT or not output:
                    self.error = True
                    self.ready.set()
                if self.error:
                    continue
                line = chunk.decode('ascii').rstrip('\n')
                self.lines.append(line)
                if line == 'READY':
                    self.ready.set()
        except (ValueError, OSError):
            self.error = True
            # readline can reject an oversize line. Drain without retaining it.
            while await stream.read(4096):
                pass
        finally:
            if output:
                self.ready.set()

    async def close(self):
        if self.process.returncode is None:
            await stop(self.process)
        await asyncio.gather(*self.tasks)

    async def finish(self, header_span, bytes_received, sent_ns, received_ns):
        if self.process.returncode is None:
            await asyncio.sleep(RETURN_GRACE_SECONDS)
        await self.close()
        if self.error or self.process.returncode != 0:
            return KernelEvidence('Kernel tracing reported an error or lost events.')
        return writer_from_trace(self.lines, header_span, bytes_received, sent_ns, received_ns)


@asynccontextmanager
async def kernel_capture(writer, enabled):
    if not enabled:
        yield None
        return
    executable = trusted_tool('bpftrace')
    if executable is None:
        yield KernelEvidence('No trusted local bpftrace executable was available.')
        return
    from .http_identity import socket_endpoint

    try:
        client = socket_endpoint(writer.get_extra_info('sockname')[:2])
        server = socket_endpoint(writer.get_extra_info('peername')[:2])
        sock = writer.get_extra_info('socket')
        program = trace_program(server, client, os.getpid(), os.fstat(sock.fileno()).st_ino,
                                os.stat('/proc/self/ns/net').st_ino)
        process = await asyncio.create_subprocess_exec(
            executable, '-q', '-B', 'line', '-k', '-e', program, stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, start_new_session=True, cwd='/',
            limit=1024, env=dict(ENVIRONMENT, BPFTRACE_PERF_RB_PAGES='8', BPFTRACE_MAX_MAP_KEYS='64'))
    except (OSError, ValueError, TypeError, AttributeError):
        yield KernelEvidence('The local kernel tracer could not be started.')
        return
    capture = Capture(process)
    try:
        try:
            await asyncio.wait_for(capture.ready.wait(), STARTUP_SECONDS)
        except TimeoutError:
            await capture.close()
            result = KernelEvidence('The local kernel tracer did not become ready in time.')
        else:
            if not capture.error and 'READY' in capture.lines:
                result = capture
            else:
                await capture.close()
                result = KernelEvidence('Kernel tracing is unavailable with the current permissions or kernel.')
        yield result
    finally:
        await capture.close()
