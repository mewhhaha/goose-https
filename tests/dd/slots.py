"""Run DD slot allocation/cancellation against persistent AOT workers."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess

from peer import context, listener, serve
from reference import FIXED, PARTIAL


def read(channel, size):
    data = bytearray()
    while len(data) < size:
        part = channel.recv(size - len(data))
        assert part
        data.extend(part)
    return data


def words(channel, count):
    return struct.unpack(f"<{count}I", read(channel, 4 * count))


@contextmanager
def process(binary, directory, port, events, payload, role):
    channel, child = socket.socketpair()
    cmd = [binary, "--allow-files", directory, "--", directory / "ca.der",
           "fixture.test:8443\n", payload, str(port), "1800", "-", "goose", role,
           *map(str, events)]
    with channel, child, subprocess.Popen(cmd, pass_fds=events, stdin=child, stdout=child) as proc:
        child.close()
        channel.settimeout(6)
        try:
            yield channel, proc.pid
            channel.shutdown(socket.SHUT_WR)
            assert channel.recv(1) == b"" and proc.wait(timeout=5) == 0
        finally:
            if proc.poll() is None:
                proc.kill()


def slots(binary, directory, payload, expected):
    with ExitStack() as stack:
        events = []
        for _ in range(16):
            fd = os.eventfd(0, os.EFD_NONBLOCK | os.EFD_CLOEXEC)
            stack.callback(os.close, fd)
            events.append(fd)
        control, _ = stack.enter_context(
            process(binary, directory, 0, events, payload, "controller"))
        workers = []
        for _ in range(4):
            sock = stack.enter_context(listener())
            wire, pid = stack.enter_context(process(
                binary, directory, sock.getsockname()[1], events, payload, "worker"))
            workers.append((sock, wire, pid))

        def submit(slot, seq, count):
            control.sendall(b"s\x07\x00")
            head = read(control, 12)
            received, split, size = struct.unpack("<3I", head)
            assert received == slot and split <= size <= 65536
            task = head + read(control, size)
            assert words(control, 2) == (seq, count)
            return task

        def cancel(seq, count, realm=7):
            control.sendall(bytes([ord("c"), realm, seq]))
            assert words(control, 1) == (count,)

        def finish(slot, seq, count):
            control.sendall(bytes([ord("f"), 0, slot]))
            assert words(control, 3) == (seq, 7, count)

        def full():
            control.sendall(b"s\x07\x00")
            assert words(control, 2) == (0, 16)

        def run(index, task, response=FIXED, stall=None, wake=None, cert="leaf"):
            sock, wire, pid = workers[index]
            wire.sendall(task)
            if response is not None:
                serve(sock, context(directory, cert), response, stall=stall,
                      wake=wake, reject=cert != "leaf")
            size, = words(wire, 1)
            assert size <= 65536
            result = json.loads(read(wire, size))
            assert not select.select([sock], [], [], 0)[0], "unexpected TCP connect"
            # Control socket duplicated onto stdin/stdout, stderr, directory
            # grant and sixteen eventfds. No connected TCP fd may survive.
            fds = list((Path("/proc") / str(pid) / "fd").iterdir())
            assert len(fds) == 20, fds
            return result

        tasks = [submit(i, i+1, i+1) for i in range(16)]
        full()
        cancel(1, 16)
        cancel(1, 16)
        assert run(0, tasks[0], None) == {"error": "cancelled"}
        full()  # even a completed worker holds its slot until finish_transfer
        finish(0, 1, 15)
        task = submit(0, 17, 16)
        cancel(1, 16)  # previous request on the same slot
        cancel(17, 16, realm=8)
        assert run(0, task) == expected
        finish(0, 17, 15)
        task = submit(0, 18, 16)
        assert run(0, task, PARTIAL, "cancel", lambda: cancel(18, 16)) == {"error": "cancelled"}
        finish(0, 18, 15)
        assert run(0, submit(0, 19, 16), PARTIAL, "timeout") == {"error": "timeout"}
        finish(0, 19, 15)
        assert run(0, submit(0, 20, 16), cert="expired")["error"].startswith("TLS")
        finish(0, 20, 15)
        tasks[0] = submit(0, 21, 16)
        with ThreadPoolExecutor(max_workers=4) as pool:
            for group in range(0, 16, 4):
                futures = [pool.submit(run, i, tasks[group+i]) for i in range(4)]
                for i in reversed(range(4)):
                    slot = group + i
                    assert futures[i].result() == expected
                    finish(slot, slot+1 if slot else 21, 16-group-(4-i))
        assert run(0, submit(0, 22, 1)) == expected
        finish(0, 22, 0)
    print("ok DD 16-slot cap, eventfd cancellation, stale IDs, cleanup and reuse across four workers")
