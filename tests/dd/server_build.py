"""Compose the shared L33/C37 stages and D9 worker in one trusted DD host."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from native import BUILD, GOOSEW, ROOT, linker
from stage import stage_worker
import affinity

VENDOR = ROOT / "vendor"
SHARED = VENDOR / "server"


def packages(work):
    for pkg in (SHARED, VENDOR/"goose-linux", VENDOR/"goose-codecs"):
        subprocess.run(["sha256sum", "--quiet", "-c", "SHA256SUMS"], cwd=pkg, check=True)
    linux, codecs = work / "linux-host", work / "codec-host"
    for package, dest, name in (("linux", linux, "linux"), ("codecs", codecs, "codecs")):
        shutil.copytree(SHARED / package, dest)
        (dest / "src").mkdir()
        (dest / "src" / name).symlink_to(VENDOR / ("goose-"+package) / name)
        sys.path.insert(0, str(dest / "integration"))
    import guest_stream
    import test_routes
    import test_event
    import full_dd
    # Replace only private git archive acquisition with verified local
    # snapshots. The DD and Scriptw archive digests are checked upstream.
    if (guest_stream.LINUX != "70e3f7ca6e51b432f5c70eea2161cc67326dadae"
            or test_event.dd.SQLITE_PIN != "dbe93e56f897e47c2c8084ce982a833032fb070b"):
        raise ValueError("shared fixture pins changed")
    def local_linux(work, checkout, revision):
        assert checkout == linux and revision == guest_stream.LINUX
        return linux

    guest_stream.archive_linux = local_linux
    test_routes.install_sqlite = lambda src, checkout: shutil.copytree(
        SHARED / "sqlite", src, dirs_exist_ok=True)
    full_dd.OUT = test_event.dd.OUT = BUILD / "server-inputs"
    return linux, guest_stream, test_event


def shared(work):
    linux, guest_stream, _ = packages(work)
    ev, entry, guest = guest_stream.stage(work, linux, sqlite=SHARED/"sqlite")
    retirement(entry)
    return ev, entry, guest


def retirement(entry):
    # Retire the entire Store on cancelled turns, even if guest code
    # catches the cancellation and returns a normally shaped response.
    from event_loop import replace
    text = replace(entry.read_text(), "fn start_turn(io:", "var turn_cancelled = false;\nfn start_turn(io:")
    text = replace(text, "    io.deadline = task.deadline;", "    turn_cancelled = false;\n    io.deadline = task.deadline;")
    text = replace(text, "            io.reply.append(reply.data);", """            if reply.status < 0 { turn_cancelled = true; }
            io.reply.append(reply.data);""")
    text = replace(text, "            let reset = script_state(eng,s,io,0);", """            if turn_cancelled || executor::expired(io.deadline) {
                budget = 0;
                return wtype::err_ok();
            }
            let reset = script_state(eng,s,io,0);""")
    text = replace(text, "                finish_turn(lane,io,out,e);", """                if turn_cancelled || !wtype::err_is_ok(e) { budget = 0; }
                finish_turn(lane,io,out,e);""")
    entry.write_text(text)


def outbound(src):
    sys.path.insert(0, str(ROOT / "scripts"))
    import prepare
    prepare.prepare()
    stage_worker(session=True, managed=True)
    names = [p.name for p in (ROOT/"src").glob("*.goose")]
    for pkg, sha in prepare.PINS.items():
        names += [n for n, _ in prepare.snapshot(pkg, sha)]
    for name in names + [k+".goose" for k in ("slots", "pump", "worker_entry", "worker_http",
                                             "worker_host", "worker_tcp", "content", "trust",
                                             "publication", "fallback")]:
        text = (BUILD/name).read_text().replace("import ascii;", "import platform.ascii;")
        if name in ("worker_entry.goose", "worker_http.goose"):
            text = text.replace("namespace client;", "namespace outboundclient;").replace(
                "client::", "outboundclient::")
        if (src / name).exists():
            raise ValueError(f"unexpected shared module {name}")
        (src / name).write_text(text)


def compile_server(profile, entry, name="event-https"):
    subprocess.run([sys.executable, ROOT / "tests/check-tools.py"], check=True)
    opt = "-O0" if profile == "fast" else "-O2"
    binary = BUILD / (name+"-"+profile)
    wasm = binary.with_suffix(".wasm")
    begin = time.perf_counter()
    subprocess.run([GOOSEW, entry, "--target", "wasm-direct", "--no-daemon",
                    "--wasm-memory64", "--wasm-max-pages", "1048576", opt, "-o", wasm],
                   check=True, timeout=240)
    middle = time.perf_counter()
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        driver = linker(Path(tmp), opt, bindings=affinity.install, large=True)
        flags = ["--baseline"] if profile == "fast" else []
        subprocess.run([driver, wasm, "--backend", "x64", "--guard-pages",
                        *flags, "-o", binary], check=True, timeout=240)
    print("server", profile, "goosew", round(middle-begin,3), "wtime-aot including linker",
          round(time.perf_counter()-middle,3), "seconds", binary.stat().st_size, "bytes", flush=True)
    return binary


def integrate(entry):
    """Install the test-only route and barrier at the existing scheduler boundaries."""
    from event_loop import block, replace
    src = entry.parent
    here = Path(__file__).parent
    slots = src / "slots.goose"
    # The generation owns the shared DD completion descriptor. Only
    # cancellation eventfds cross the supervisor's exec boundary.
    host = src / "worker_host.goose"
    host_text = replace(host.read_text(),
                        "cached_cancel0 = if cached_argc == 25 || cached_argc == 26 { option_uncached(9, 2147483647) } else { option_uncached(6, 2147483647) };",
                        "cached_cancel0 = if cached_argc == 24 { option_uncached(8, 2147483647) } else { option_uncached(6, 2147483647) };")
    host.write_text(replace(host_text, "(cached_argc == 25 || cached_argc == 26) && slot > 0 && slot < 16 { return option_uncached(9 + slot,",
                            "cached_argc == 24 && slot > 0 && slot < 16 { return option_uncached(8 + slot,"))
    text = replace(slots.read_text(), "fn dd_notify() { assert(linux::notify(ddhost::option(8, 2147483647)) == 0); }", "")
    text = "import linux.completion;\n" + replace(text, "        dd_notify();", "        assert(completion::signal() == 0);")
    receipts = (here / "managed_queue.goose").read_text()
    (src / "relay_queue.goose").write_text((here / "relay_queue.goose").read_text() + receipts)
    text = replace(text, receipts, "")
    # Before the listener opens, create all four owners so no listener or
    # accepted socket can be inherited across a generation boundary.
    startup = block(text, "    if transfer_threads.len == 0 {", "    var slot = 0;")
    text = replace(text, startup, "    assert(transfer_threads.len == 4);\n")
    text += "\nfn start_transfers() {\n    qlimit<RelayPart>(4);\n" + startup + "}\n"
    text = replace(text, "struct TransferResult {", """struct TransferResult {
    short_post: bool = false,
    partial_post: bool = false,""")
    text = replace(text, "struct Transfer {", "struct Transfer {\n    coded: bool = false,\n    expires: i64 = 0,")
    text = replace(text, "var task = Transfer { realm:", "var task = Transfer { coded:relay_coded, expires:relay_expiry, realm:")
    text = replace(text, "        let rules = task.bytes", """        relay_owner = RelayPart { slot:task.slot, serial:task.serial, lane:lane, .. };
        relay_expiry = task.expires;
        relay_coded = task.coded;
        short_upload = false;
        unfinished_upload = false;
        let rules = task.bytes""")
    text = replace(text, "        previous = task.serial;", """        assert(lease.fd < 0);
        done.short_post = short_upload;
        done.partial_post = unfinished_upload;
        c.streaming = false;
        previous = task.serial;""")
    slots.write_text("import relay_queue;\n"+text)

    pump = src / "pump.goose"
    pump.write_text(replace(pump.read_text(), "    let active = transfer_slots[done.slot];", """
    let active = transfer_slots[done.slot];
    if done.short_post { short_posts += 1; }
    if done.partial_post && linux::wait_one(ddhost::cancel_fd(done.slot),linux::READ,0) > 0 {
        assert(done.short_post);
        cancelled_writes += 1;
    }""") + "\nvar short_posts: i64 = 0;\nvar cancelled_writes: i64 = 0;\n")

    http = src / "worker_http.goose"
    http.write_text("import relay_queue;\n" + replace(http.read_text(),
        'let advertise = mode == "goose-coded";',
        'let advertise = relay_coded && mode == "goose-managed";'))
    tcp = src / "worker_tcp.goose"
    text = replace(tcp.read_text(), "    let ok = pump(", "    c.streaming = true;\n    let ok = pump(")
    text = replace(text, "    let now_mono = if lease.prepared_mono > 0 { let t = lease.prepared_mono; lease.prepared_mono = 0; t } else { clock_ns() };\n    let deadline = now_mono + budget * 1000000;",
                   """    let now_mono = clock_ns();
    lease.prepared_mono = 0;
    let deadline = min(relay_expiry, now_mono + budget * 1000000);
    if now_mono >= deadline || linux::wait_one(0,linux::READ,0) != 0 {
        https::stop(c,true);
        error.append("cancelled");
        return false;
    }""")
    # Restrict the real Linux buffer for the maximum-size upload probe.
    # Do not cap writes in software or count EAGAIN as a partial write.
    text = replace(text, "            let n = linux::write(fd, out[sent..]);",
                   """            if linux::wait_one(0,linux::READ,0) != 0 { error.append("cancelled"); return false, false; }
            if sent == 0 && relay_coded && c.state == https::READING && out.len > 40960 {
                assert(linux::send_buffer(fd,4096) == 0);
            }
            let n = linux::write(fd, out[sent..]);
            if relay_coded && c.state == https::READING && out.len > 40960 && n > 0 {
                unfinished_upload = n < out.len - sent;
                if unfinished_upload { short_upload = true; }
            }""")
    text = replace(text, "        if c.state >= 0 && !coding::consume(reader, body, c, cancel, deadline, error) {",
                   """        while c.state >= 0 {
            if coding::consume(reader, body, c, cancel, deadline, error) &&
               offer_part(c,body,cancel) {
                if body.progress.more { continue; }
                break;
            }""")
    tcp.write_text("import relay_queue;\n"+text)
    text = entry.read_text()
    for old, new in [
        ("    // Direct Scriptw responses", """    if (req_path == "/relay" || req_path == "/relay-coded") && worker_idx == rt_find_worker("fixture") {
        relay_begin(cidx,req,req_path == "/relay-coded");
        return;
    }
    // Direct Scriptw responses"""),
        ("    let db, err = sqlite::open(image);",
         """    let digest = bignum::sha256(image[..]);
    if digest[..] != route_pin[..] { return false; }
    let db, err = sqlite::open(image);"""),
        ('    g_srv.public_listener = tcp::listen("127.0.0.1:0");',
         """    if linux::wait_one(0,linux::READ,0) != 0 {
        stop_transfers();
        stop_pool();
        script_shutdown();
        assert(completion::shutdown() == 0);
        exit(2);
    }
    g_srv.public_listener = tcp::listen("127.0.0.1:0");"""),
        # A closed pre-stream socket has no output slot. Skip publication
        # but always run DD's normal ownership/accounting epilogue.
        ("    if job.stream_handle < 0 && executor::expired(job.deadline) {",
         """    if stopping && job.stream_handle < 0 {
        assert(!g_pool.conns[job.conn].active);
    } else if job.stream_handle < 0 && executor::expired(job.deadline) {"""),
        ("    if op == 0 {\n        g_fetch.jobs[slot].can_memoize", """    if op == 0 {
        if stopping { submit_fetch(slot,0,"",-3); return; }
        g_fetch.jobs[slot].can_memoize"""),
        ("        if job.state == FETCH_TIMER && (executor::expired(job.wake)",
         """        if stopping && job.state == FETCH_TIMER { submit_fetch(slot,0,"",-3); continue; }
        if job.state == FETCH_TIMER && (executor::expired(job.wake)"""),
        ("    let expected = setting(1);", "    if !start_generation() { exit(2); }"),
        ("    g_srv.script_timeout_ms = setting(2);", "    g_srv.script_timeout_ms = setting(5);"),
        ("    init_fetches();", "    init_fetches();\n    start_transfers();"),
        ("    write_stdout(line);\n        var poll", "    write_stdout(line);\n    flush_stdout();\n    var poll"),
        ("        tcp::watch(poll, g_srv.public_listener, false);", """        if !stopping {
            tcp::watch(poll,0,false);
            tcp::watch(poll,g_srv.public_listener,false);
        }"""),
        ("        let n = tcp::wait(poll, wait_ms);", """        wait_ms = relay_watch(poll,wait_ms);
        let n = tcp::wait(poll, wait_ms);
        // Observe control loss before processing any newly readable client.
        if !stopping && linux::wait_one(0,linux::READ,0) != 0 { begin_drain(); }"""),
        ("            if h == g_srv.public_listener {", """            if stopping || relay_ready(h,flags) { continue; }
            if h == g_srv.public_listener {"""),
        ("        if served >= expected && g_fetch.active == 0 && pool_active_count(g_pool) == 0 { break; }",
         """        relay_pump();
        if stopping && transfer_count == 0 && g_fetch.active == 0 && g_encoding.pending == 0 { break; }"""),
        ("    assert(served == expected && g_fetch.active == 0 && g_fetch.input_bytes == 0);\n    tcp::close(g_srv.public_listener);",
         """    assert(stopping && transfer_count == 0 && g_fetch.active == 0 && g_fetch.input_bytes == 0);
    assert(finished == transfer_seq && js_slots[7].pins == 0);
    for c, idx in g_pool.conns { if c.active { pool_close_conn(g_pool,idx); } }
    stop_transfers();
    assert(pool_active_count(g_pool) == 0);"""),
        ('cancelled," ",peak,"\\n");', '''cancelled," ",peak," ",parts_sent," ",max_part," ",full," ",stopped," ",finished," ",blocked," ",short_writes," ",coded_frames," ",coded_stopped," ",revoked_streams," ",short_posts," ",cancelled_writes,"\\n");'''),
    ]:
        text = replace(text, old, new)
    entry.write_text(text + (here / "relay.goose").read_text())
