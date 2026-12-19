"""Attribute a cold interpreted DD launch. This cannot pass the lease test."""
import argparse
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile
import time

from lifecycle import Server, Policy, durable, certificates, issuer, sign, provision, Supervisor
from server_build import BUILD, shared, outbound, integrate, compile_server
from native import build
import mixed_bench

# The signed fixture restores exactly two Scriptw workers. Both must compile,
# validate and complete synchronous initialization before public readiness.
ROUTE = [
    ("script", "        if !scriptw_compile(scriptw_id, source, binding_names[..], err_out) { return false; }"),
    ("js", "    if !sw::compile_dd_worker_js(model, bytes, err) { return false; }"),
    ("validate", "    return script_prepare(key,bytes[..],err);"),
    ("sync", '        if !scriptw_run(scriptw_id, -1, "", unused, err_out) {'),
]
START = [
    ("generation", "    if !start_generation() { exit(2); }"),
    ("settings", "    g_srv.script_timeout_ms = setting(5);"),
    ("routes", "    if !load_routes() { script_shutdown(); exit(2); }"),
    ("storage", "    if !ctrl_load_active_deployments(res) {"),
]
END = [
    ("fetches", "    init_fetches();"),
    ("https", "    start_transfers();"),
    ("encoders", "    start_pool();"),
    ("lanes", "    // Accepted descriptors cannot leak into the interpreter processes."),
    ("listen", '    g_srv.public_listener = tcp::listen("127.0.0.1:0");'),
    ("ready", "    write_stdout(line);\n    flush_stdout();\n    var poll"),
]


def instrument(entry):
    from event_loop import replace
    source = entry.read_text()
    for label, marker in START + ROUTE + END:
        indent = marker[:len(marker)-len(marker.lstrip())]
        source = replace(source, marker, f'{indent}boot_mark("{label}");\n' + marker)
    source += r'''
fn boot_mark(label: const u8[:]) {
    var stamp: u8[>..] = [];
    format(stamp,"boot ",clock_ns()," ",label,"\n");
    write_stderr(stamp[..]);
}
'''
    # Emit only lane-local durations. Worker clocks need no common origin.
    marker = "            let loaded, e = wrt::engine_compile_module(eng,task.data[..task.code_len]);"
    source = replace(source, "        if native == 0 {\n" + marker,
                     "        var boot_compile: i64 = 0;\n        if native == 0 {\n"
                     "            let before_compile = clock_ns();\n" + marker +
                     "\n            boot_compile = clock_ns() - before_compile;")
    marker = "                finish_turn(lane,io,out,e);"
    source = replace(source, marker, r'''                let duration = clock_ns() - guest_start;
                var timing: u8[>..] = [];
                format(timing,"lane ",lane," ",boot_compile," ",duration," ",guest_init," ",guest_fetch,"\n");
                write_stderr(timing[..]);
                boot_compile = 0;
''' + marker)
    entry.write_text(source)


def report(trace, elapsed, traced):
    trace.seek(0)
    lines = [line.split() for line in trace.read().decode().splitlines()]
    if not traced:
        assert not lines
        return
    marks = [line for line in lines if line[0] == "boot"]
    turns = [line for line in lines if line[0] == "lane"]
    assert len(marks) + len(turns) == len(lines)
    assert [label for _, _, label in marks] == [name for name, _ in START + ROUTE*2 + END]
    times = [int(stamp) for _, stamp, _ in marks]
    assert all(a < b for a, b in zip(times, times[1:]))
    # clock_ns has an instance-local origin. Subtract durations only.
    outside = elapsed - (times[-1] - times[0])
    assert outside >= 0
    labels = ([k for k, _ in START] + [k+str(i) for i in (1, 2) for k, _ in ROUTE]
              + [k for k, _ in END[:-1]])
    print("stages_ms", *(f"{name}={(times[i+1]-times[i])/1e6:.3f}" for i, name in enumerate(labels)),
          f"outside={outside/1e6:.3f}")
    assert len(turns) == 4, turns
    for i, row in enumerate(turns):
        lane, compile_time, duration, init, fetch = map(int, row[1:])
        assert 0 <= lane <= 8 and (lane == 8) == (i < 2)
        assert duration >= init + fetch and min(compile_time, init, fetch) >= 0
        assert (compile_time > 0) == (init > 0) == (i < 3)
        assert (fetch > 0) == (i >= 2)
        print("turn_ms", i+1, f"lane={lane}", f"compile={compile_time/1e6:.3f}",
              f"execute={duration/1e6:.3f}", f"init={init/1e6:.3f}", f"fetch={fetch/1e6:.3f}")


def launch_once(ev, path, writer, server, image, policy, run, traced):
    def controller(resources, exe, grant, key, floor, observed, guard=None):
        durable(grant, "control.db", image)
        instance = Server(resources, exe, grant, key, floor, observed, image, native=False, budget=3500)
        instance.supervisor = guard
        instance.trace = trace
        return instance

    path.mkdir()
    with ExitStack() as stack:
        trace = stack.enter_context(tempfile.TemporaryFile())
        services = provision(stack, path, policy)
        host = Supervisor(stack, path, writer, server, services, controller=controller)
        receipt = host.confirm(policy)
        assert receipt
        begin = time.monotonic_ns()
        # The ordinary signed grant is distinct from the 3000 ms partition
        # and expiry checks in lifecycle.py. Keep those tests unchanged.
        assert host.launch(policy, receipt)
        ready = time.monotonic_ns()
        assert ev.read(host.running.port, "ok") == b"first-version"
        first = time.monotonic_ns()
        assert ev.read(host.running.port, "ok") == b"first-version"
        second = time.monotonic_ns()
        host.drain()
        print("launch", run, server.name, "traced", traced, "ms", f"ready={(ready-begin)/1e6:.3f}",
              f"first={(first-begin)/1e6:.3f}", f"first_request={(first-ready)/1e6:.3f}",
              f"second_request={(second-first)/1e6:.3f}")
        report(trace, ready-begin, traced)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=["fast", "release"], required=True)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--untraced", action="store_true")
    args = parser.parse_args()
    if not __debug__ or not 1 <= args.rounds <= 10:
        parser.error("require assertions and 1 to 10 rounds")
    writer = build(args.profile, "admission")
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)
        ev, entry, _ = shared(work)
        outbound(entry.parent)
        integrate(entry)
        mixed_bench.instrument(entry)
        if not args.untraced:
            instrument(entry)
        server = compile_server(args.profile, entry, "boot-profile")
        print("interpreted server", args.profile, sha256(server.read_bytes()).hexdigest())
        subprocess.run(["/usr/bin/python3", "-B", Path(__file__).with_name("images.py"), entry.parent, work],
                       check=True, timeout=120)
        image = (work/"first-version").read_bytes()
        certificates(work)
        key, public = issuer(work, "first.key")
        policy = Policy(11, public, sign(key, (work/"ca.pem").read_bytes(), 11))
        for index in range(args.rounds):
            launch_once(ev, work/str(index), writer, server, image, policy, index+1, not args.untraced)


if __name__ == "__main__":
    main()
