"""Run DD slot allocation/cancellation against persistent AOT workers."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess

from peer import context, listener, serve
from reference import FIXED, PARTIAL
from coding import chunks
import stock
import spawn_probe


def read(channel, size):
    data = bytearray()
    while len(data) < size:
        part = channel.recv(size - len(data))
        assert part
        data.extend(part)
    return data


def words(channel, count):
    return struct.unpack(f"<{count}I", read(channel, 4 * count))


def slots(binary, directory, payload, expected, profile):
    with ExitStack() as stack:
        events = []
        for _ in range(17):
            fd = os.eventfd(0, os.EFD_NONBLOCK | os.EFD_CLOEXEC)
            stack.callback(os.close, fd)
            events.append(fd)
        notify = events.pop()
        sock = stack.enter_context(listener())
        channel, child = socket.socketpair()
        stack.enter_context(channel)
        stack.enter_context(child)
        command = [binary, "--allow-files", directory, "--", directory / "ca.der",
                   "fixture.test:8443\n", payload, str(sock.getsockname()[1]),
                   "3000", "-", "goose-coded", str(notify), *map(str, events)]
        # Start the unmodified scheduler with a submission that would be
        # refused by qput even if the pool started. No network is involved.
        stock_run = subprocess.run(command, pass_fds=[notify, *events], input=b"x\x07\0",
                                   capture_output=True, timeout=7)
        assert (stock_run.returncode, stock_run.stdout, stock_run.stderr) == (
            1, b"", b"Host: host failure\n"), stock_run
        assert not select.select([notify, sock], [], [], 0)[0]
        command[0] = stack.enter_context(spawn_probe.pair(binary, profile))
        proc = stack.enter_context(subprocess.Popen(
            command, pass_fds=[notify, *events], stdin=child, stdout=child, stderr=subprocess.PIPE))
        stack.callback(lambda: proc.kill() if proc.poll() is None else None)
        child.close()
        channel.settimeout(7)
        credits = 0

        def submit(seq, count, realm=7, oversized=False):
            channel.sendall(bytes([ord("x" if oversized else "s"), realm, 0]))
            got = words(channel, 2)
            assert got == (seq, count), got

        def cancel(seq, count, realm=7):
            channel.sendall(bytes([ord("c"), realm, seq]))
            assert words(channel, 1) == (count,)

        def wait():
            nonlocal credits
            assert select.select([notify], [], [], 7)[0], proc.poll()
            credits += os.eventfd_read(notify)

        def finish(count):
            nonlocal credits
            if not credits:
                wait()
            credits -= 1
            channel.sendall(b"f\0\0")
            seq, realm, slot, size = words(channel, 4)
            assert size <= 61440
            result = json.loads(read(channel, size))
            assert words(channel, 1) == (count,)
            return seq, realm, slot, result

        def exchange(response=FIXED, cert="leaf", stall=None, wake=None):
            serve(sock, context(directory, cert), response, stall=stall, wake=wake,
                  reject=cert != "leaf", coded=True)

        def descriptors():
            for pid in pids:
                fds = list((Path("/proc") / pid / "fd").iterdir())
                # stdio, directory grant, completion event and 16 cancellations
                assert len(fds) == 21, (pid, fds)

        # Four real workers stall in TLS while we fill the remaining slots.
        for i in range(1, 17):
            submit(i, i, realm=7 + i % 2)
        # /proc/.../children requires CONFIG_CHECKPOINT_RESTORE. Check
        # the PPID for instances of our own executable on either kernel.
        pids = []
        for exe in Path("/proc").glob("[0-9]*/exe"):
            try:
                if exe.samefile(command[0]) and (exe.parent / "stat").read_text().split()[3] == str(proc.pid):
                    pids.append(exe.parent.name)
            except (FileNotFoundError, PermissionError, ProcessLookupError):
                continue
        assert len(pids) == 4, pids
        submit(0, 16)
        cancel(16, 16)
        cancel(16, 16)
        # Require four simultaneous connections before releasing any request.
        class Accepted:
            def __init__(self):
                self.pair = sock.accept()

            def accept(self):
                return self.pair

        first = [Accepted() for _ in range(4)]
        with ThreadPoolExecutor(max_workers=4) as pool:
            work = [pool.submit(serve, peer, context(directory), FIXED, coded=True)
                    for peer in first]
            work.extend(pool.submit(exchange) for _ in range(11))
            for task in work:
                task.result()
        while credits < 16:
            wait()
        assert credits == 16
        submit(0, 16)  # Completed slots still belong to their submitting realm.
        seen = set()
        for count in reversed(range(16)):
            seq, realm, slot, result = finish(count)
            assert 1 <= seq <= 16 and seq not in seen
            assert realm == 7 + seq % 2 and slot == seq - 1
            seen.add(seq)
            assert result == ({"error": "cancelled"} if seq == 16 else expected), result
        assert not select.select([sock], [], [], 0)[0], "unexpected TCP connect"
        descriptors()
        submit(0, 0, oversized=True)
        submit(17, 1, realm=8)
        cancel(1, 1, realm=8)
        cancel(17, 1, realm=7)
        exchange()
        assert finish(0) == (17, 8, 0, expected)
        descriptors()
        submit(18, 1)
        exchange(PARTIAL, stall="cancel", wake=lambda: cancel(18, 1))
        assert finish(0) == (18, 7, 0, {"error": "cancelled"})
        descriptors()
        submit(19, 1)
        exchange(PARTIAL, stall="timeout")
        assert finish(0) == (19, 7, 0, {"error": "timeout"})
        descriptors()
        submit(20, 1)
        exchange(cert="expired")
        seq, realm, slot, result = finish(0)
        assert (seq, realm, slot) == (20, 7, 0) and result["error"].startswith("TLS")
        descriptors()
        submit(21, 1)
        exchange(chunks(stock.zstd(bytes(65536)), b"zstd"))
        assert finish(0) == (21, 7, 0, {"error": "result exceeds queue limit"})
        descriptors()
        submit(22, 1)
        exchange(chunks(stock.brotli(b"x\0y"), b"br"))
        seq, realm, slot, result = finish(0)
        assert (seq, realm, slot) == (22, 7, 0)
        assert result == dict(expected, headers=[["Transfer-Encoding", "chunked"], ["X-Body", "yes"]])
        descriptors()
        assert not credits and not select.select([notify], [], [], 0)[0]
        # DD stop_transfers must drain the uncollected result, send the
        # four real stop packets and join every parked worker.
        submit(23, 1)
        exchange()
        channel.shutdown(socket.SHUT_WR)
        assert channel.recv(1) == b"" and proc.wait(timeout=5) == 0
        sizes = struct.unpack("<4I", proc.stderr.read())
        assert len(set(sizes)) == 1 and 65536 < sizes[0] <= 262144, sizes
        print(f"::warning::BLOCKED {profile} shared scheduler DD startup needs {sizes[0]} bytes "
              "per worker. Only the test linker admits up to 262144.")
        assert os.eventfd_read(notify) == 1
        assert all(not Path("/proc", pid).exists() for pid in pids)
    print("ok DD startup experiment, native queue, four joined workers, 16 slots, realms, cancellation and bounds")
