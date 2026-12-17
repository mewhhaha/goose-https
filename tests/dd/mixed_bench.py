"""Paired DD transport boundary against the same live restored Scriptw guest."""
from collections import defaultdict
from contextlib import ExitStack
from hashlib import sha256
import math
import select
import socket
import statistics
import struct
from time import perf_counter_ns

from bench import FIELDS, endpoint, read_exact
from peer import context, listener, closed
from persistent import connect
from reference import CODINGS, URL
from stage import DD
from test import REQUEST
from wire import LIMIT, records


def instrument(entry, *, native=False):
    # Lane-private wall clocks. Only the producer is instrumented, equally
    # for both arms. Never write payloads or secrets to the timing stream.
    from event_loop import replace
    text = entry.read_text()
    reset = "            if !reset || budget == 0 {"
    if native:
        observe_reset = "            assert(io.native > 0);"
        restore = "if dd_guest_step(io.native,guest::RESTORE,0,0,[]) != 0 { budget = 0; }"
        observed = restore.replace("budget = 0;", "guest_restore = 6; budget = 0;") + " else { guest_restore = 7; }"
    else:
        observe_reset = """            guest_restore = if !reset { 1 } else if budget == 0 { 2 }
                else if !s.mems[0].is_flat0 { 3 } else if image.len != s.fast_mem0.len { 4 } else { 5 };"""
        restore = "} else if !restore_private_image(s,image[..]) { budget = 0; }"
        observed = restore.replace("budget = 0;", "guest_restore = 6; budget = 0;")
    for before, after in [
        ("fn start_turn(io:", """var guest_start: i64 = 0;
var guest_init: i64 = 0;
var guest_restore: i64 = 0;
var guest_setup: i64 = 0;
var guest_fetch: i64 = 0;
var guest_resume: i64 = 0;
var guest_suspend: i64 = 0;
fn start_turn(io:"""),
        ("                start_turn(io,task,out);", """                guest_start = clock_ns();
                guest_setup = 0;
                guest_init = 0;
                guest_restore = 0;
                guest_fetch = 0;
                guest_resume = 0;
                guest_suspend = 0;
                start_turn(io,task,out);"""),
        ('        let init = script_call(eng,s,io,"dd_init",empty);', """        let init_begin = clock_ns();
        let init = script_call(eng,s,io,"dd_init",empty);
        guest_init = clock_ns() - init_begin;"""),
        (reset, observe_reset+"\n"+reset),
        (restore, observed),
        ('            r = script_call(eng,s,io,"dd_fetch",args);', '''            let before_fetch = clock_ns();
            guest_setup = before_fetch - guest_start;
            r = script_call(eng,s,io,"dd_fetch",args);
            guest_fetch = clock_ns() - before_fetch;'''),
        ("            r = script_resume(eng,s,io,lane,r);", """            let begin_resume = clock_ns();
            r = script_resume(eng,s,io,lane,r);
            guest_resume += clock_ns() - begin_resume;"""),
        ("            script_publish(lane,op,0,0,StorageToken {},buf", """            let suspended = clock_ns();
            script_publish(lane,op,0,0,StorageToken {},buf"""),
        ("            let reply = script_receive(lane);", """            let reply = script_receive(lane);
            guest_suspend += clock_ns() - suspended;"""),
        ("                finish_turn(lane,io,out,e);", r'''                if task.data.len - task.code_len >= 32768 {
                    let spent = clock_ns() - guest_start;
                    var sample: u8[>..] = [];
                    format(sample,"guest ",spent," ",guest_setup," ",guest_fetch," ",guest_resume," ",guest_suspend," ",guest_init," ",guest_restore," ",store.cont_vals.len," ",budget,"\n");
                    write_stderr(sample[..]);
                }
                finish_turn(lane,io,out,e);'''),
    ]:
        text = replace(text, before, after)
    entry.write_text(text)


def transaction(ev, port, item, pipe, sock, ctx, packet, expected):
    start = perf_counter_ns()
    pipe.sendall(packet)
    with connect(sock, ctx) as peer:
        handshake = perf_counter_ns()
        request = read_exact(peer, len(expected))
        head, body = request.split(b"\r\n\r\n", 1)
        assert sorted(head.split(b"\r\n")) == sorted(expected.split(b"\r\n\r\n")[0].split(b"\r\n")), head
        assert body == ev.BLOCK
        ready = perf_counter_ns()
        digest = sha256()
        size = 0
        with ev.request(port, "bulk", item["coding"], body) as origin, origin.makefile("rb") as stream:
            # Keep record boundaries identical despite producer scheduling.
            while data := stream.read(8192):
                size += len(data)
                assert size <= LIMIT
                peer.sendall(data)
                digest.update(data)
        emitted = perf_counter_ns()
        status, u, h, b = struct.unpack("<4I", read_exact(pipe, 16))
        assert status == 200 and u == len(URL) and h <= 65536 and b == 262144, (status, u, h, b)
        assert read_exact(pipe, u) == URL.encode()
        headers = read_exact(pipe, h)
        decoded = read_exact(pipe, b)
        end = perf_counter_ns()
        assert digest.hexdigest() == item["wire_sha256"]
        assert sha256(decoded).hexdigest() == item["decoded_sha256"]
        closed(peer)
    assert not select.select([sock], [], [], 0)[0]
    return ((end-start, ready-start, emitted-ready, end-emitted, handshake-start, ready-handshake), headers.removeprefix(
        b"HTTP/1.1 200 OK\r\n").rstrip(b"\r\n"))


def summary(name, rows):
    times = sorted(row[0] for row in rows)
    medians = [statistics.median(column)/1e6 for column in zip(*rows, strict=True)]
    print(name, f"n={len(rows)} p95={times[math.ceil(.95*len(times))-1]/1e6:.3f}",
          "medians_ms", *(f"{v:.3f}" for v in medians), flush=True)


def compare(ev, producer, directory, binary, trace, count, *, native=False, detailed=False):
    if detailed:
        import phases
        samples = defaultdict(list)
    modes = [r for r in records() if r["route"] == "bulk"]
    fields = FIELDS[:3] + [ev.BLOCK]
    packet = struct.pack("<5I", 5000, *map(len, fields)) + b"".join(fields)
    expected = REQUEST.split(b"Content-Length:")[0].replace(b"identity", CODINGS)
    expected += b"Content-Length: 32768\r\n\r\n" + ev.BLOCK
    rows, order = {}, []
    with ExitStack() as stack:
        cancel, wake = socket.socketpair()
        stack.enter_context(cancel)
        stack.enter_context(wake)
        ctx = context(directory)
        ctx.set_ecdh_curve("X25519")
        names = []
        ctx.set_servername_callback(lambda conn, server, ctx: names.append(server))
        arms = {}
        for name in ("goose", "curl"):
            sock = stack.enter_context(listener())
            port = str(sock.getsockname()[1])
            command = ([binary, "--allow-files", directory, "--", directory/"ca.der", "-", "-", port,
                        "5000", str(cancel.fileno()), "goose-coded", "on", "fresh"]
                       if name == "goose" else [DD/"transport", port, directory/"ca.pem", "coded", "on"])
            pipe, _ = stack.enter_context(endpoint(name, command, cancel, 2*(count+1)*len(modes)))
            arms[name] = pipe, sock
            rows[name] = {m["coding"]: [] for m in modes}
        # Each replica begins from the same snapshot. Reverse the arm
        # at every position so compulsory retirements hit both equally.
        for replica in range(2):
            with producer() as port:
                for turn in range(count+1):
                    for i in range(len(modes)):
                        index = (i+turn) % len(modes)
                        item = modes[index]
                        headers = []
                        for name in list(arms)[::(-1 if (index+turn+replica)%2 else 1)]:
                            stamps, head = transaction(ev, port, item, *arms[name], ctx, packet, expected)
                            if detailed and name == "goose":
                                sample = phases.costs(arms[name][0])
                                if turn:
                                    samples["client",item["coding"]].append(sample)
                            headers.append(head)
                            order.append((replica, turn, name, item["coding"]))
                            if turn:
                                rows[name][item["coding"]].append(stamps)
                        assert headers[0] == headers[1], headers
        assert names == ["fixture.test"] * len(order)
    print("wall ms: total, request through TLS, producer through last send, remaining reply, through handshake, remaining POST")
    for name, by_coding in rows.items():
        for mode, group in by_coding.items():
            summary(f"{name} {mode}", group)
        summary(f"{name} mix", sum(by_coding.values(), []))
    trace.seek(0)
    measured = []
    reasons = ["other", "reset_failed", "no_snapshot", "non_flat", "growth_restored", "same_size", "rejected", "native_restored"]
    restores = dict.fromkeys(reasons, 0)
    rebuilt = 0
    timeline = [[], []]
    retire = {"continuations": 0, "limit": 0}
    lines = trace.readlines()
    if detailed:
        lines = phases.report(lines, order, samples)
    if native:
        # Two startup realms and one public worker on each replica.
        assert lines.count(b"opened\n") == lines.count(b"closed\n") == 6, lines[:8]
        lines = [line for line in lines if line not in (b"opened\n", b"closed\n")]
    for line, (replica, turn, arm, mode) in zip(lines, order, strict=True):
        tag, *values = line.split()
        assert tag == b"guest", line
        total, setup, fetch, resume, wait, init, reason, arena, budget = map(int, values)
        assert budget > 0
        if not timeline[replica]:
            uses = 0
        assert (init > 0) == (uses == 0), (line, uses)
        uses += 1
        timeline[replica].append((arm, mode, init > 0, arena))
        if arena > 16384 or uses == (1024 if native else 64):
            retire["continuations" if arena > 16384 else "limit"] += 1
            uses = 0
        assert 0 < wait <= resume and 0 < setup+fetch+resume <= total
        if turn:
            assert 0 <= init <= setup and 0 <= reason < len(reasons)
            restores[reasons[reason]] += 1
            rebuilt += int(init > 0)
            measured.append((total, init, setup-init, fetch, resume-wait, wait, total-setup-fetch-resume))
    for left, right in zip(*timeline, strict=True):
        assert left[0] != right[0] and left[1:] == right[1:], (left, right)
    print("retirements incl warmup", retire, "peak continuation values", max(x[3] for x in timeline[0]))
    print("producer ms: turn, dd_init, other setup, dd_fetch, active resumes, published waits, remainder")
    summary("Scriptw", measured)
    print("dd_init calls", rebuilt, "restore decisions", restores, flush=True)
    # Refusal counts as a failed gate even if a later turn succeeds.
    assert restores["native_restored" if native else "growth_restored"] == len(measured)
    assert rebuilt < len(measured), "no warm turn"
