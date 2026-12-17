"""Fetch only the pinned DD sources used by the comparison. Never edit DD."""
from hashlib import sha256
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
DD = ROOT / "build/dd"
REV = "ca6dff2f2a5a09cafd2ce8e27f53ab5fccdcbeae"
FILES = {
    "src/dd_isolates.goose": "18d36a4b5570970e1f4a7b86c3666c76beaedbd080b4dab251591394430e328c",
    "src/dd_outbound.goose": "9b8f3844568cb894bc454625933594b6da42987c771d81ed82cea41502425e23",
    "src/platform/http.goose": "02ee1482dbdf681a0bcabd410c34bf98c923a284b3609b8a5f6782bd554be742",
    "src/platform/ascii.goose": "f4f787dc75feb8b36ef5ca7b1a4be38a587ae1f052154277b69bd09c67326e80",
    "host/native/curl.c": "8cdb5897e962472bb74201f785cb7e7b21efaf32beddb3b9ad49ab1baac0e078",
    "host/native/bytes.h": "549f9936fd5e9cff3f3dfa0891244abf1f7a9006600cb2b2050378ca98d4d2d9",
}


def fetch():
    DD.mkdir(parents=True, exist_ok=True)
    for name, digest in FILES.items():
        dest = DD / Path(name).name
        if not dest.exists():
            data = subprocess.check_output([
                "curl", "-q", "--fail", "--silent", "--show-error", "--retry", "3",
                f"https://raw.githubusercontent.com/mewhhaha/dd/{REV}/{name}"])
            if sha256(data).hexdigest() != digest:
                raise ValueError(f"wrong DD source {name}")
            dest.write_bytes(data)
        if sha256(dest.read_bytes()).hexdigest() != digest:
            raise ValueError(f"unexpected cached DD source {name}")


if __name__ == "__main__":
    fetch()


def stage_worker(session=False, managed=False, pool=False, original_json=False):
    """Stage pinned DD policy, JSON boundary and request/response helpers."""
    fetch()
    build = DD.parent
    (build / "ascii.goose").write_bytes((DD / "ascii.goose").read_bytes())
    original = (DD / "http.goose").read_text()
    api = original[original.index("root struct Request"):original.index("fn send(")]
    # Preserve DD's response and decoding logic. The harness substitutes
    # pipe I/O for native transfer/take while retaining the real curl.c.
    legacy = original[original.index("fn send("):original.index("// A transfer can include")]
    legacy = legacy.replace("fn send(", "fn legacy_send(")
    legacy = (legacy[:legacy.index("    res.status = transfer(")] +
              "    res.status = ddhost::legacy(method, url, req.headers[..], body, req.timeout_ms,"
              " effective, res.headers, res.body);\n"
              '    if res.status < 0 { res.error.append("legacy transport unavailable"); return false; }\n'
              + legacy[legacy.index("    if res.status <= 0"):])
    helpers = original[original.index("// A transfer can include"):]
    adapter = (ROOT / "integrations/dd/adapter.goose").read_text()
    (build / "worker_http.goose").write_text(
        "namespace client;\nimport std;\nimport ascii;\nimport http1;\n"
        "import https;\nimport worker_tcp;\nimport worker_host;\nimport fallback;\nimport content;\n" + api + helpers + legacy + adapter)
    outbound = (DD / "dd_outbound.goose").read_text()
    entry = outbound[outbound.index("fn allowed_destination("):outbound.index("thread_fn transfer_worker")]
    failed = "    if !client::send(req, method[..], url[..], body[..], res) {"
    if entry.count(failed) != 1:
        raise ValueError("DD failure path changed")
    entry = entry.replace(failed, failed + "\n        assert(res.body.len == 0);")
    if session:
        # One serial owner for a fixed realm and grant. Preserve DD's
        # complete parsing, destination check and response serialization.
        signature = "fn transfer_one(slot: i64,"
        call = "client::send(req, method[..], url[..], body[..], res)"
        if entry.count(signature) != 1 or entry.count(call) != 1:
            raise ValueError("DD serial worker dispatch changed")
        entry = ("import https;\nimport worker_tcp;\n" +
                 entry.replace(signature, "fn transfer_one(c: https::Client&, lease: ddtcp::Lease&, slot: i64,")
                      .replace(call, "client::dispatch(req, method[..], url[..], body[..], res, c, lease)"))
    # Change only the queued body suffix, never the independent stock
    # JSON oracle or single-transfer driver. fetch() checks all source hashes.
    if managed or pool:
        if not original_json:
            # Refuse to remove any additional operation at this boundary.
            suffix = r"""    var rb64: u8[>..] = [];
    base64::encode(rb64, res.body[..]);
    out.append("],\"body_b64\":");
    json::format_string(out, rb64[..]);
    out.push('}');
}"""
            if not entry.rstrip().endswith(suffix):
                raise ValueError("DD response body encoding changed")
            entry = entry.rstrip().removesuffix(suffix) + "    finish_result(out, res.body[..]);\n}\n"
        entry += (ROOT / "integrations/dd/result.goose").read_text()
    (build / "worker_entry.goose").write_text(
        "import std;\nimport json;\nimport base64;\nimport ascii;\nimport worker_http;\n"
        "fn http_authority(url: const u8[:], dst: u8[:]) -> i64 { client::authority(url, dst) }\n"
        + entry)
    (build / "worker_host.goose").write_bytes((ROOT / "tests/dd/host.goose").read_bytes())
    (build / "worker_tcp.goose").write_bytes((ROOT / "integrations/dd/tcp.goose").read_bytes())
    (build / "content.goose").write_bytes((ROOT / "integrations/dd/content.goose").read_bytes())
    (build / "publication.goose").write_bytes((ROOT / "integrations/dd/publication.goose").read_bytes())
    (build / "trust.goose").write_bytes((ROOT / "integrations/dd/trust.goose").read_bytes())
    (build / "fallback.goose").write_bytes((ROOT / "tests/dd/fallback.goose").read_bytes())
    # Preserve the complete worker, queue startup, slot ownership and join.
    # L13 cannot serialize the full DD response limit into one packet.
    lifecycle = outbound[outbound.index("const OUTBOUND_LIMIT"):outbound.index("fn allowed_destination(")]
    lifecycle += outbound[outbound.index("thread_fn transfer_worker"):]
    marker = "        assert(qput(done));"
    if lifecycle.count(marker) != 1:
        raise ValueError("DD completion queue changed")
    lifecycle = lifecycle.replace(marker, "        bound_result(done);\n" + marker)
    if managed:
        lifecycle = managed_workers(lifecycle)
        stage_pump(build)
    (build / "slots.goose").write_text(
        "import std;\nimport os;\nimport binary;\nimport linux.wakeup;\n"
        "import worker_entry;\nimport worker_host;\nimport fallback;\n"
        + lifecycle + (ROOT / "tests/dd/slots.goose").read_text())


def managed_workers(lifecycle):
    """Adapt the pinned DD queue in the build tree. Refuse source drift."""
    def change(before, after):
        nonlocal lifecycle
        if lifecycle.count(before) != 1:
            raise ValueError(f"DD policy staging marker changed {before}")
        lifecycle = lifecycle.replace(before, after)

    change("struct Transfer {", """struct Transfer {
    realm: i64 = 0,
    serial: i64 = 0,
    head: publication::Head = publication::Head {},
    receipts: i64[4] = [0; 4],""")
    change("struct TransferResult {", """struct TransferResult {
    serial: i64 = 0,
    lane: i64 = -1,
    parked: bool = false,""")
    change("thread_fn transfer_worker() {", """thread_fn transfer_worker(lane: i64) {
    var c = https::Client {};
    var lease = ddtcp::Lease { enabled: true, watch_fd: ddhost::generation_watch(), .. };
    var previous: i64 = 0;""")
    change("if task.slot < 0 { http_close();", "if task.slot < 0 { ddtcp::release(lease, c); http_close();")
    change("var done = TransferResult { slot: task.slot, .. };",
           "var done = TransferResult { serial: task.serial, lane: lane, slot: task.slot, .. };")
    change("        transfer_one(task.slot, task.bytes[task.split..], task.bytes[..task.split], done.bytes);",
           """        let rules = task.bytes[..task.split];
        if ddtcp::withdrawn(lease) {
            done.bytes.append("{\\"error\\":\\"cancelled\\"}");
        } else if ddtcp::assign(lease, c, task.realm, task.head, rules,
                         previous > 0 && task.receipts[lane] == previous) {
            transfer_one(c, lease, task.slot, task.bytes[task.split..], rules, done.bytes);
        } else { done.bytes.append("{\\"error\\":\\"missing policy assignment\\"}"); }
        previous = task.serial;""")
    change("        assert(qput(done));", """        if done.bytes.len < 9 || done.bytes[..9] != "{\\"status\\"" { ddtcp::release(lease, c); }
        done.parked = lease.fd >= 0;
        assert(qput(done));""")
    change("        dd_notify();", """        dd_notify();
        if lease.fd >= 0 {
            let ticket = decision(lane);
            if ticket == -previous {
                ddtcp::release(lease, c);
                assert(qput(Retired { previous }));
            } else { assert(ticket == previous); }
        }""")
    change("        qlimit<Transfer>(OUTBOUND_LIMIT);",
           "        limit_receipts();\n        qlimit<Transfer>(OUTBOUND_LIMIT);")
    change("for _ in 4 { transfer_threads.push(thread_spawn(transfer_worker)); }",
           "for lane in 4 { transfer_threads.push(thread_spawn(transfer_worker, lane)); }")
    change("var task = Transfer { slot: slot, split: rules.len, .. };",
           """var task = Transfer { realm: realm, serial: transfer_seq + 1, head: policy_head,
                          receipts: receipts, slot: slot, split: rules.len, .. };""")
    return ("import https;\nimport worker_tcp;\nimport publication;\n"
            "var policy_head = publication::Head {};\nvar receipts: i64[4] = [0; 4];\n" + lifecycle +
            (ROOT / "tests/dd/managed_queue.goose").read_text())

def stage_pump(build):
    """Take the transfer branch of DD js_pump and the invalidation in js_abort."""
    text = (DD / "dd_isolates.goose").read_text()
    start = text.index("    while transfer_count > 0", text.index("fn js_pump()"))
    branch = text[start:text.index("    let now = clock_ns();", start)]
    marker = "        let active = finish_transfer(result.slot);"
    if branch.count(marker) != 1 or not branch.endswith("    }\n"):
        raise ValueError("DD transfer pump changed")
    # One event per fixture command. Interpose receipt checks before DD
    # frees the slot. Keep its qpoll, instance lookup and delivery path.
    branch = branch.replace("let result, ok", "var result, ok")
    branch = branch.replace(marker, "        let active = resolve_transfer(result, reply);")
    branch = branch[:-6] + "        return true;\n    }\n    return false;\n"
    begin = text.index("    js_slots[slot].aborted = true;", text.index("fn js_abort("))
    abort = text[begin:text.index("    var n = js_live.len;", begin)]
    template = (ROOT / "tests/dd/pump.goose").read_text()
    (build / "pump.goose").write_text(template.replace("// STAGE_PUMP", branch)
                                      .replace("// STAGE_ABORT", abort))


def stage_generation(cuts):
    """Pause a real state writer after partial I/O and before each commit boundary."""
    source = (ROOT / "integrations/dd/generation.goose").read_text()
    # Put the test hooks in the same namespace. No test branch or fault
    # controls in the source used outside this harness.
    if not cuts:
        (DD.parent / "generation.goose").write_text(source)
        return
    source += "\n" + (ROOT / "tests/dd/state_checkpoint.inc").read_text()
    hooks = [
        ("    let n, rc = linux::write_at(file, 0, record);",
         """    checkpoint("C");
    let first, err = linux::write_at(file, 0, record[..48]);
    if first != 48 || err != 0 { let _ = linux::close(file); return false; }
    checkpoint("P");
    let rest, rc = linux::write_at(file, 48, record[48..]);
    let n = first + rest;
    checkpoint("W");"""),
        ("    // wt_mutate", '    checkpoint("F");\n    // wt_mutate'),
        ("    return linux::sync(dir) == 0;", """    checkpoint("R");
    let synced = linux::sync(dir) == 0;
    checkpoint("D");
    return synced;"""),
    ]
    for before, after in hooks:
        if source.count(before) != 1:
            raise ValueError("generation checkpoint changed")
        source = source.replace(before, after)
    (DD.parent / "generation.goose").write_text(source)
