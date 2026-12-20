"""Serial B9 only. Correlate DD lane and operation IDs using the Linux monotonic clock."""
from statistics import median

from bench import read_exact
from instrument import FRAME, TIMES, COUNTS


def clock(adapter):
    """Private test runner only. Reuse the existing Linux clock_gettime binding."""
    from event_loop import replace
    text = replace(adapter.read_text(), 'name == "gl_interrupt" ||', 'name == "gl_cpu_ns" || name == "gl_interrupt" ||')
    marker = "export fn gl_interrupt("
    adapter.write_text(replace(text, marker, """export fn gl_cpu_ns() -> i64 {
    var stamp: i64[2] = [0;2];
    if view_clock(2,stamp) != 0 { host_fail(); }
    return stamp[0]*1000000000+stamp[1];
}
""" + marker))


def instrument(entry):
    from event_loop import replace
    s = entry.read_text()
    s += r'''
extern fn gl_cpu_ns() -> i64;
fn phase(label: const u8[:], id: i64, cpu: i64) {
    var buf: u8[>..] = [];
    format(buf,"phase ",clock_ns()," ",id," ",label," ",cpu,"\n");
    write_stderr(buf);
}
'''
    def mark(marker, label, key, *, after=False):
        nonlocal s
        code = f'phase("{label}",{key},0);'
        s = replace(s, marker, marker+" "+code if after else code+" "+marker)

    mark("    var rc = dd_scriptw_submit(slot,", "send", "slot")
    mark("                start_turn(io,task,out);", "received", "lane")
    mark("            let reply = script_receive(lane);", "received", "lane", after=True)
    mark("    var msg = ScriptResult {", "publish", "lane")
    mark("            g_fetch.local_reads += reply.local_reads;", "result", "reply.lane")
    mark("    send_part(lane,work);", "issue", "work.sid")
    marker = "        encode_work(job, done, state, false);"
    s = replace(s, marker, '''        phase("begin",job.sid,0);
        let cpu_start = gl_cpu_ns();
        encode_work(job, done, state, false);
        phase("end",job.sid,gl_cpu_ns()-cpu_start);''')
    mark("        g_encoding.pending -= 1;", "accepted", "done.sid")
    mark("        g_fetch.jobs[slot].state = FETCH_WRITE;", "blocked", "slot")
    s = replace(s, "else if g_pool.slots[conn.out_slot].len == 0 { submit_fetch(slot, 0, \"\", 0); }",
                'else if g_pool.slots[conn.out_slot].len == 0 { phase("flushed",slot,0); submit_fetch(slot, 0, "", 0); }')
    # An event wait can overlap useful guest or encoder work. Only count
    # waits with a writer parked separately from the global loop wait.
    marker = "        let n = tcp::wait(poll, wait_ms);"
    s = replace(s, marker, '''        let writer = g_fetch.jobs[0].state == FETCH_WRITE || g_fetch.jobs[1].state == FETCH_WRITE;
        let before_wait = clock_ns();
        let n = tcp::wait(poll, wait_ms);
        if writer { phase("writable",0,clock_ns()-before_wait); }''')
    entry.write_text(s)


def costs(pipe):
    data = dict(zip(TIMES+COUNTS, FRAME.unpack(read_exact(pipe, FRAME.size)), strict=True))
    assert data["ca_checks"] == data["cv_checks"] == 1
    # 1 CA import parse + 2 fresh handshake parses (peer leaf + single-hop root).
    assert data["cert_parses"] == 3 and data["key_copies"] == 2, data
    assert data["handshake_feed"] >= data["chain"] + data["cert_verify"] > 0
    assert data["open_aead"] and data["record_bytes"] >= data["body_bytes"] > 0
    return data


def report(lines, order, samples):
    # Each restored host has its own monotonic origin. Preserve the order
    # of causally related writes in the shared file across both lifetimes.
    events = [(int(t), int(key), label, int(value))
                    for line in lines if line.startswith(b"phase ")
                    for _, t, key, label, value in [line.decode().split()]]
    events = [event for event in events if event[2] not in ("publish", "received") or event[1] != 8]
    # Serial requests, no concurrent guest turns on this diagnostic path.
    starts = [i for i, e in enumerate(events) if e[2] == "send"][::10]
    assert len(starts) == len(order) and starts[0] == 0
    for lo, hi, (_, turn, arm, mode) in zip(starts, starts[1:]+[len(events)], order, strict=True):
        batch = events[lo:hi]
        def span(begin, end, count):
            pending = {}
            elapsed = []
            for t, key, label, _ in batch:
                if label == begin:
                    assert key not in pending
                    pending[key] = t
                if label == end:
                    start = pending.pop(key)
                    assert t >= start
                    elapsed.append(t-start)
            assert not pending and (count is None or len(elapsed) == count), (mode, begin, len(elapsed))
            return sum(elapsed)
        n = 0 if mode == "identity" else 9
        times = {
            "guest_ipc": span("send","received",10) + span("publish","result",10),
            "encode_out": span("issue","begin",n),
            "encode_in": span("end","accepted",n),
            "encoder_wall": span("begin","end",n),
            "encoder_cpu": sum(v for _,_,label,v in batch if label == "end"),
            "socket_park": span("blocked","flushed",None),
            "socket_poll": sum(v for _,_,label,v in batch if label == "writable"),
        }
        assert bool(times["encoder_cpu"]) == bool(n)
        assert times["socket_poll"] <= times["socket_park"]
        if turn:
            samples["producer-"+arm,mode].append(times)
    for (arm, mode), rows in sorted(samples.items()):
        keys = ("start", "handshake_feed", "chain", "cert_verify", "seal", "open_aead", "record_copy",
                "body_feed", "body_copy", "content", "to_reply", "poll", "io") if arm == "client" else rows[0]
        print("median_ms", arm, mode, len(rows), *(f"{k}={median(r[k] for r in rows)/1e6:.4f}" for k in keys))
    return [line for line in lines if not line.startswith(b"phase ")]
