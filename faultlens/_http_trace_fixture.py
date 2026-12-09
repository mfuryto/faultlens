"""One disposable HTTP connection with a shared accepted socket and no journal events."""

import json
import os
from pathlib import Path
import signal
import socket
import sys
import time


def publish(path, state):
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(state), encoding='utf-8')
    temporary.replace(path)


def serve(path, mode):
    status = b'HTTP/1.1 204 No Content\r\n'
    headers = b'X-FaultLens-Fixture: ready\r\n\r\n'
    with socket.create_server(('127.0.0.1', 0)) as listener:
        listener.settimeout(15)
        state = {'port': listener.getsockname()[1], 'main_pid': os.getpid()}
        # Keep the worker birth safely after systemd's activation timestamps.
        time.sleep(0.15)
        publish(path, state)
        connection, _ = listener.accept()
        with connection, connection.makefile('rb') as reader:
            connection.settimeout(12)
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            remaining = 8192
            while remaining:
                line = reader.readline(remaining)
                remaining -= len(line)
                if line == b'\r\n':
                    break
                if not line:
                    return
            else:
                return

            read_gate, write_gate = os.pipe()
            pid = os.fork()
            if pid == 0:
                os.close(write_gate)
                listener.close()
                try:
                    if os.read(read_gate, 1) != b'1':
                        os._exit(1)
                    os.close(read_gate)
                    connection.sendall(headers if mode == 'split' else status + headers)
                    # Both processes hold the accepted socket until the probe closes it.
                    reader.read()
                    os._exit(0)
                except OSError:
                    os._exit(1)
            os.close(read_gate)
            try:
                publish(path, {**state, 'worker_pid': pid, 'socket_inode': os.fstat(connection.fileno()).st_ino})
                if mode == 'split':
                    connection.sendall(status)
                os.write(write_gate, b'1')
            finally:
                os.close(write_gate)
                _, outcome = os.waitpid(pid, 0)
            if outcome:
                raise RuntimeError('The shared-socket worker failed')
    # Leave the invocation inspectable until the test stops this transient unit.
    signal.pause()


if __name__ == '__main__':
    if len(sys.argv) != 3 or sys.argv[2] not in {'single', 'split'}:
        raise SystemExit('Expected a fixture state file and the single or split mode.')
    serve(Path(sys.argv[1]), sys.argv[2])
