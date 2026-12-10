"""One explicit HTTP status check against a user-specified loopback endpoint."""

import asyncio
from dataclasses import dataclass
from ipaddress import ip_address
import re
from secrets import token_hex
import socket
import time
from urllib.parse import urlsplit

MAX_ENDPOINT_LENGTH = 2048
MAX_RESPONSE_HEADERS = 8192
TIMEOUT_SECONDS = 2
URL_HELP = 'Enter a loopback http:// URL using localhost, a 127.x.x.x address, or [::1].'
AUTHORITY = re.compile(r'(?:localhost|[0-9.]+|\[[0-9a-f:]+\])(?::[0-9]{1,5})?\Z', re.IGNORECASE | re.ASCII)
TARGET = re.compile(r"(?:[A-Za-z0-9/?:@!$&'()*+,;=_.~\-]|%[0-9A-Fa-f]{2})+\Z", re.ASCII)
STATUS = re.compile(rb'HTTP/1\.[01] ([1-5][0-9]{2})(?: [\t\x20-\x7e\x80-\xff]*)?\Z')
HEADER = re.compile(rb"[!#$%&'*+\-.^_`|~0-9A-Za-z]+:[\t\x20-\x7e\x80-\xff]*\Z")
LIMIT = ('This check covers the local socket at the time shown. Upstream applications, response body, historical '
         'availability and the original application operation remain unverified.')
NO_RESPONSE_REASONS = {
    'timeout': 'The check timed out.',
    'unavailable': 'The local connection could not complete.',
    'denied': 'Local socket access was denied.',
    'refused': 'The local endpoint refused the connection.',
    'invalid_response': 'No usable final HTTP response was received.',
    'header_limit': 'Response headers exceeded the check limit.',
}


@dataclass(frozen=True)
class Endpoint:
    url: str
    address: str
    port: int
    authority: str
    target: str
    family: socket.AddressFamily


def parse_endpoint(value):
    if (not isinstance(value, str) or not value or len(value) > MAX_ENDPOINT_LENGTH
            or any(not 33 <= ord(char) <= 126 for char in value) or '#' in value):
        raise ValueError(URL_HELP)
    try:
        parts = urlsplit(value)
        if parts.scheme != 'http' or not AUTHORITY.fullmatch(parts.netloc):
            raise ValueError
        port = parts.port if parts.port is not None else 80
        address = ip_address('127.0.0.1' if parts.hostname == 'localhost' else parts.hostname)
        if not 1 <= port <= 65535 or not address.is_loopback:
            raise ValueError
        if address.version == 6 and address.compressed != '::1':
            raise ValueError
    except ValueError:
        raise ValueError(URL_HELP) from None
    target = parts.path or '/'
    if '?' in value:
        target += '?' + parts.query
    if not target.startswith('/') or target.startswith('//') or not TARGET.fullmatch(target):
        raise ValueError('Use a valid HTTP path and percent-encode spaces or other reserved bytes.')
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    return Endpoint(value, str(address), port, parts.netloc, target, family)


class InvalidResponse(ValueError):
    """The endpoint did not return a recognizable final HTTP response."""


async def response_status(reader):
    remaining = MAX_RESPONSE_HEADERS
    while True:
        headers = await reader.readuntil(b'\r\n\r\n')
        remaining -= len(headers)
        if remaining < 0:
            raise asyncio.LimitOverrunError('HTTP header limit', len(headers))
        first, *fields = headers[:-4].split(b'\r\n')
        code = STATUS.fullmatch(first)
        if code is None or not all(HEADER.fullmatch(field) for field in fields):
            raise InvalidResponse
        status = int(code[1])
        if status == 101 or status >= 200:
            end = MAX_RESPONSE_HEADERS - remaining
            return status, (end - len(headers), end)


async def observe_owner(writer, probe, kernel=None):
    from .http_identity import IDENTITY_TIMEOUT_SECONDS, socket_endpoint, trace

    try:
        server = socket_endpoint(writer.get_extra_info('peername')[:2])
        client = socket_endpoint(writer.get_extra_info('sockname')[:2])
    except (TypeError, ValueError):
        return None, 'The TCP connection addresses were unavailable.'
    try:
        async with asyncio.timeout(IDENTITY_TIMEOUT_SECONDS):
            if kernel is None:
                return await asyncio.to_thread(trace, server, client, probe=probe), None
            return await asyncio.to_thread(trace, server, client, probe=probe, kernel=kernel), None
    except TimeoutError:
        return None, 'The socket and systemd identity checks timed out.'
    except (OSError, ValueError):
        return None, 'The local TCP or process identity could not be verified.'


async def check(url, *, kernel_trace=False):
    """Validate the URL immediately before opening one local TCP connection."""
    from .http_identity import ResponseProbe
    from .http_kernel_trace import Capture, KernelEvidence, kernel_capture, tcp_bytes_received

    endpoint = parse_endpoint(url)
    writer = None
    status = None
    identity, identity_error = None, None
    checked_at_us = None
    kernel = None
    try:
        connect_at = time.monotonic()
        async with asyncio.timeout(TIMEOUT_SECONDS):
            reader, writer = await asyncio.open_connection(
                endpoint.address, endpoint.port, family=endpoint.family,
                flags=socket.AI_NUMERICHOST, limit=MAX_RESPONSE_HEADERS)
        remaining = TIMEOUT_SECONDS - (time.monotonic() - connect_at)
        async with kernel_capture(writer, enabled=kernel_trace) as capture:
            kernel = capture if isinstance(capture, KernelEvidence) else None
            sock = writer.get_extra_info('socket') if isinstance(capture, Capture) else None
            if sock is not None:
                try:
                    if tcp_bytes_received(sock):
                        kernel = KernelEvidence('The socket received data before the traced GET.')
                except (OSError, ValueError):
                    kernel = KernelEvidence('The initial TCP receive counter could not be verified.')
            async with asyncio.timeout(remaining):
                token = token_hex(16)
                request = (f'GET {endpoint.target} HTTP/1.1\r\nHost: {endpoint.authority}\r\n'
                           f'X-FaultLens-Probe-ID: {token}\r\nConnection: keep-alive\r\n\r\n')
                sent_ns = time.monotonic_ns()
                writer.write(request.encode('ascii'))
                await writer.drain()
                status, header_span = await response_status(reader)
                received_ns = time.monotonic_ns()
                checked_at_us = time.time_ns() // 1000
            if isinstance(capture, Capture) and kernel is None:
                try:
                    count = tcp_bytes_received(sock)
                except (OSError, ValueError):
                    kernel = KernelEvidence('The final TCP receive counter could not be verified.')
                else:
                    kernel = await capture.finish(header_span, count, sent_ns, received_ns)
        state = 'response'
        identity, identity_error = await observe_owner(
            writer, ResponseProbe(token, status, sent_ns // 1000, received_ns // 1000), kernel)
    except TimeoutError:
        state = 'timeout'
    except asyncio.LimitOverrunError:
        state = 'header_limit'
    except (InvalidResponse, asyncio.IncompleteReadError):
        state = 'invalid_response'
    except PermissionError:
        state = 'denied'
    except ConnectionRefusedError:
        state = 'refused'
    except OSError:
        state = 'unavailable'
    finally:
        if writer is not None:
            writer.close()
    return {'endpoint': endpoint.url, 'state': state, 'status': status, 'identity': identity,
            'identity_error': identity_error, 'kernel_trace': kernel.reason if kernel else None,
            'checked_at_us': checked_at_us or time.time_ns() // 1000}


def summary(result, target=None):
    """Lead with the live HTTP outcome and the strength of its attribution."""
    from .http_identity import compare

    status = result['status']
    if status is None:
        return {
            'HTTP response': 'No usable response',
            'Systemd invocation': 'Unverified',
            'Writer and uncertainty': NO_RESPONSE_REASONS[result['state']],
        }
    category = {1: 'protocol upgrade', 2: 'success', 3: 'redirect', 4: 'client error', 5: 'server error'}
    observed = result.get('identity') or {}
    invocation = observed.get('invocation_id') if observed.get('manager_confirmed') else None
    invocation_text = 'Unverified'
    writer = observed.get('sender_pid')
    uncertainty = f'Writer confirmed (PID {writer}).' if writer else 'Response writer unverified.'
    if invocation:
        source = 'verified writer' if writer else 'socket ownership'
        invocation_text = f"{observed['unit']} / {invocation} ({source})"
        if target and target.get('unit'):
            relation = compare(observed, target).partition(' | ')[0]
            if relation == 'Different service':
                uncertainty += ' The selected service’s response is unverified.'
            elif relation == 'Same service' and target.get('invocation_id'):
                uncertainty += ' Link to the selected invocation is unverified.'
            if relation != 'Same service':
                invocation_text += f' · {relation}'
    return {
        'HTTP response': f'Endpoint answered · HTTP {status} ({category[status // 100]})',
        'Systemd invocation': invocation_text,
        'Writer and uncertainty': uncertainty,
    }


def detail(result, target=None):
    from .http_identity import compare
    from .investigation import utc

    status = result['status']
    if status is not None:
        if 200 <= status < 300:
            outcome = 'Endpoint returned a successful HTTP status.'
        elif 300 <= status < 400:
            outcome = 'Endpoint returned a redirect. Health of the redirect destination is unverified.'
        elif 400 <= status < 500:
            outcome = 'Endpoint returned a client-error status. The health check is inconclusive.'
        elif status >= 500:
            outcome = 'Endpoint returned a server error.'
        else:
            outcome = 'Endpoint offered a protocol upgrade. Application health is unverified.'
    else:
        outcome = NO_RESPONSE_REASONS[result['state']] + ' Application health is unverified.'
    view = {'HTTP result': f'HTTP {status} | {outcome}' if status is not None else outcome}
    observed = result.get('identity')
    if observed:
        if target:
            view['Link to selected service'] = compare(observed, target)
        if observed.get('sender_pid'):
            view['Response sender PID'] = observed['sender_pid']
        view['Identity evidence'] = observed['reason']
        if observed.get('sender_evidence'):
            view['Response sender evidence'] = observed['sender_evidence']
    else:
        view['Identity evidence'] = 'Uncertain | ' + (result.get('identity_error') or 'No live socket attribution.')
    if result.get('kernel_trace'):
        view['Kernel trace'] = result['kernel_trace']
    view['Current endpoint'] = result['endpoint']
    view['Checked at (UTC)'] = utc(result['checked_at_us'])
    if target:
        view['Selected service'] = target['unit']
        if target.get('invocation_id'):
            view['Selected invocation'] = target['invocation_id']
    if observed:
        if observed['unit']:
            label = 'Socket owner service' if observed['manager_confirmed'] else 'Service suggested by cgroup'
            if observed.get('sender_pid') and observed['manager_confirmed']:
                label = 'Response sender service'
            view[label] = observed['unit']
        if observed['pid']:
            view['Socket owner PID'] = observed['pid']
        elif pids := observed.get('pids'):
            label = 'Reported socket owner PIDs' if len(pids) > 1 else 'Reported socket owner PID'
            view[label] = ', '.join(map(str, pids))
            if not observed.get('sender_pid') and not observed['invocation_id'] and observed.get('owner_evidence'):
                view['Reported owner evidence'] = [
                    f"PID {owner['pid']} | {owner['unit'] or 'Service unverified'} | "
                    f"{owner['invocation_id'] or owner['reason'] or 'Invocation unverified'}"
                    for owner in observed['owner_evidence']
                ]
        if observed['invocation_id']:
            label = 'Response sender invocation' if observed.get('sender_pid') else 'Socket owner invocation'
            view[label] = observed['invocation_id']
    return {**view, 'Limits': LIMIT}
