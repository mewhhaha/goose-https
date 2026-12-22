"""Insert monotonic clocks into disposable benchmark sources only."""
from pathlib import Path
import struct

import handshake_costs

TIMES = ("start", "hello", "connect", "poll", "io", "handshake_feed", "body_feed",
         "trust_read", "init_client", "roots", "kem", "ecdh", "fallback",
         "shared", "chain", "cert_verify", "seal", "open_aead", "record_copy", "body_copy", "content", "to_reply")
TIMES += ("trust_fill", "trust_io", "trust_match", "receive_copy", "stage_copy", "plain_copy", "app_copy", "http_feed",
          "reader_setup", "content_setup", "http_reset", "socket_setup", "poll_setup")
# TLS on this fixture authenticates one leaf with one ECDSA root, then
# verifies CertificateVerify with the leaf. Track the call sites separately.
SIGNATURE = ("curve", "der", "decode", "scalars", "generator_mul", "peer_mul", "affine")
TIMES += ("leaf", "issuer_scan", "issuer", "path", "chain_sig", "expiry", "cv_leaf")
TIMES += tuple(f"{phase}_{stage}" for phase in ("ca", "cv") for stage in SIGNATURE)
B15_COUNTS = ("record_bytes", "body_appends", "body_bytes", "key_copies", "cert_parses",
              "ca_checks", "cv_checks", "socket_reads", "polls", "app_records", "app_bytes", "opens")
B15_FRAME = struct.Struct(f"<{len(TIMES)+len(B15_COUNTS)}Q")
COUNTS = B15_COUNTS + ("direct_records", "direct_bytes", "staged_bytes")
PRIOR_TIMES = TIMES
B17_FRAME = struct.Struct(f"<{len(PRIOR_TIMES)+len(COUNTS)}Q")
B18_TIMES = PRIOR_TIMES + ("open_tag", "open_ctr")
B18_FRAME = struct.Struct(f"<{len(B18_TIMES)+len(COUNTS)}Q")
TIMES = B18_TIMES + ("open_hw",)
FRAME = struct.Struct(f"<{len(TIMES)+len(COUNTS)}Q")
DRIVER = ("worker_total", "command", "dispatch", "emit", "policy", "configure", "drive", "pump",
          "ca_directory", "ca_open", "ca_close_dir", "ca_stat", "again_total")
DRIVER_FRAME = struct.Struct(f"<{len(TIMES)+len(DRIVER)+len(COUNTS)}Q")


TLS_TIMES = TIMES + DRIVER + handshake_costs.TIMERS
TLS_FRAME = struct.Struct(f"<{len(TLS_TIMES)+len(COUNTS)}Q")
PUBLIC_TIMES = TIMES + ("ca_joint_mul", "cv_joint_mul")
PUBLIC_FRAME = struct.Struct(f"<{len(PUBLIC_TIMES)+len(COUNTS)}Q")


def surround(text, marker, before, after):
    if text.count(marker) != 1:
        raise ValueError(f"check timing boundary {marker}")
    return text.replace(marker, f"{before}\n{marker}\n{after}")


def measure_signature(text, marker, key):
    # Separate success-path spans inside the original verifier. Match a
    # whole source block so changes to the pin require explicit review.
    tick = f"begin_{key}"
    return surround(text, marker, f"let {tick} = clock_ns();",
                    f"if costs::phase == 1 {{ costs::ca_{key} += clock_ns() - {tick}; }} "
                    f"if costs::phase == 2 {{ costs::cv_{key} += clock_ns() - {tick}; }}")


def signatures(build, public_verify):
    stages = {
        "ec": {
            "decode": ("let q, okq = ec_decode(c, pk);", "let s, oks = ec_scalar(c, sig[c.len..]);"),
            "scalars": ("let e = nreduce(c, ec_bits2int(c, digest)[..]);", "let g = ec_generator(c);"),
            "generator_mul": ("let p1 = ec_mul(c, u1[..], g);",),
            "peer_mul": ("let p2 = ec_mul(c, u2[..], q);",),
            "affine": ("let pt = ec_add(c, p1, p2);", "let x, y, ok = ec_affine(c, pt);"),
        },
        "x509": {
            "curve": ("let curve = curve_of_key(key_cert.key_type);",),
            "der": ("let raw, okd = bignum::ecdsa_sig_from_der(curve, sig);",),
        },
    }
    if public_verify:
        # This upstream verifier has one joint multiplication. Do not
        # attribute that span to either of the original two operations.
        baseline = stages.pop("ec")
        stages["pv_ec"] = {
            "decode": baseline["decode"],
            "scalars": (baseline["scalars"][0], "let u2 = nmul(c, r[..], w[..]);"),
            "joint_mul": ("let pt = ec_mul2_vartime(c, u1[..], q, u2[..]);",),
        }
    for module, points in stages.items():
        path = build / (module + ".goose")
        text = path.read_text().replace("import std;", "import std;\nimport costs;\nimport os;")
        if module in ("ec", "pv_ec"):
            marker = "    if sig.len != 2 * c.len { return false; }\n    let q, okq = ec_decode(c, pk);"
            text = surround(text, marker,
                            "if costs::phase == 1 { costs::ca_checks++; } "
                            "if costs::phase == 2 { costs::cv_checks++; }", "")
        else:
            marker = "fn parse(der: const u8[:]) -> Cert, i64 {"
            text = surround(text, marker, "", "costs::cert_parses++;")
            marker = "let kb, okk = key_bytes(d, key_cert.key);"
            if text.count(marker) != 2:
                raise ValueError("check X.509 key extraction")
            text = text.replace(marker, marker + " if costs::phase != 0 { costs::key_copies++; }")
        for key, (start, *end) in points.items():
            if end:
                pos = text.index(start, text.index("fn ecdsa_verify_digest("))
                start = text[pos:text.index(end[0], pos) + len(end[0])]
            text = measure_signature(text, start, key)
        path.write_text(text)
    if not public_verify:
        p256_path = build / "p256_verify.goose"
        if p256_path.exists():
            text = p256_path.read_text().replace("import std;", "import std;\nimport costs;")
            marker = "    if pk.len != 65 || pk[0] != 4 || sig.len != 64 || digest.len < 32 { return false; }"
            text = surround(text, marker,
                            "    if costs::phase == 1 { costs::ca_checks++; }\n"
                            "    if costs::phase == 2 { costs::cv_checks++; }", "")
            p256_path.write_text(text)


def driver(build):
    # The 20-byte prefix has already been read. End before writing the
    # timing frame. Use shared boundaries for adjacent worker intervals.
    worker = build / "bench_worker.goose"
    text = worker.read_text()
    for prefix, before in (
        ("req.timeout_ms =", "let command_begin = clock_ns();"),
        ("let ok = client::dispatch(", "let dispatch_begin = clock_ns();"),
        ("reply.clear();", "let reply_begin = clock_ns();"),
        ("costs::report();", """let done = clock_ns();
    costs::worker_total = done - command_begin;
    costs::command = dispatch_begin - command_begin;
    costs::dispatch = reply_begin - dispatch_begin;
    costs::emit = done - reply_begin;"""),
    ):
        line, = (line for line in text.splitlines() if line.strip().startswith(prefix))
        text = surround(text, line, before, "")
    worker.write_text(text)

    adapter = build / "worker_http.goose"
    text = adapter.read_text()
    for key, start, end in (
        ("policy", "    let host, port, target = endpoint(url);", "    let advertise = mode == "),
        ("configure", "    if lease.enabled && ddtcp::prepare(", "    // DD owns a private result"),
    ):
        if text.count(start) != 1 or text.count(end) != 1:
            raise ValueError(f"review driver interval {key}")
        span = text[text.index(start):text.index(end, text.index(start))].rstrip()
        text = surround(text, span, f"let {key}_begin = clock_ns();",
                        f"costs::{key} += clock_ns() - {key}_begin;")
    adapter.write_text(text)


def stage(build, *, reparse, borrow=False, public_verify=False, driver_costs=False, tls_costs=False):
    # Generate both sides of the fixed-width frame from the same ordered schema.
    times = PUBLIC_TIMES if public_verify else TIMES
    counters = times + (DRIVER if driver_costs else ()) + COUNTS
    if tls_costs:
        if not driver_costs or public_verify or reparse or borrow:
            raise ValueError("TLS clocks require the default driver")
        counters = TLS_TIMES + COUNTS
        handshake_costs.stage(build/"handshake.goose")
    template = Path(__file__).with_name("costs.goose").read_text()
    (build / "costs.goose").write_text(template.replace(
        "// DECLARE", "\n".join(f"var {key}: i64 = 0;" for key in counters)).replace(
        "// WRITE", "\n".join(f"binary::write_u64le(frame, {key} as u64); {key} = 0;"
                              for key in counters)))

    signatures(build, public_verify)
    # Time the existing provider calls only in disposable --costs builds.
    # No per-block clocks and no input or key material in the report.
    provider = build / "gcm.goose"
    text = provider.read_text().replace("import std;", "import std;\nimport os;\nimport costs;")
    hw_marker = "        let hw = gcm_hw_crypt(g, j0, aad, data, want_tag[..tag_bytes], false);"
    if text.count(hw_marker) != 1:
        raise ValueError("review GCM hardware open boundary")
    text = surround(text, hw_marker,
                    "        let hw_start = clock_ns();",
                    "        if hw >= 0 { costs::open_hw += clock_ns() - hw_start; }")
    text = surround(text, "    let want = gcm_tag(g, j0, aad, data);",
                    "    let tag_start = clock_ns();",
                    "    costs::open_tag += clock_ns() - tag_start;")
    # The seal path calls the same routine but returns a tag.
    call = "    aes_ctr_xor(g.aes, cb, data, true);"
    marker = call + "\n    return true;"
    if text.count(marker) != 1:
        raise ValueError("review GCM open boundary")
    provider.write_text(text.replace(marker, "    let ctr_start = clock_ns();\n" + call +
                                    "\n    costs::open_ctr += clock_ns() - ctr_start;\n    return true;"))
    markers = {
        "trust": [("pem.append(page[..n]);", "trust_fill"),
                  ("let equal = file_equal(prior,", "trust_match"),
                  ("let n, rc = linux::read_at(file,", "trust_io")],
        "worker_http": [("if !ddhost::trust(mode, lease)", "trust_read"),
                        ("var c = https::Client", "init_client"),
                        ("if !lease.enabled { ddtcp::release(lease, c); https::reset_retired(c); }", "init_client"),
                        ("state = https::start_pool(", "start"),
                        ("var content = coding::Content", "content_setup")],
        "https": [("tls::client_start(", "hello"),
                  ("let phase = http1::feed_into(", "http_feed"),
                  ("tls::client_config_reuse(", "roots")],
        "worker_tcp": [("let fd = if reused", "connect"),
                       ("let count = linuxabi::socket(linuxabi::POLL,", "poll"),
                       ("let n = linux::write(", "io"),
                       ("let n = linux::read(", "io"),
                       ("https::feed_into(", "feed")],
        "pool": [("fn pool_issuers(", "issuer_scan")],
        "verify": [("let leaf, e = parse(leaf_der);", "leaf"),
                   ("let root = pool_cert(roots, ri);", "issuer"),
                   ("let se = check_signature(top, root);", "chain_sig"),
                   ("pe = check_path(root, chain,", "path")],
        "handshake": [("c.inbuf.append(", "receive_copy"),
                      ("rec.append(c.inbuf);", "stage_copy"),
                      ("payload = copy(p);", "plain_copy"),
                      ("app.append(payload);", "app_copy"),
                      ("let ek = bignum::mlkem_ek_from_seed(", "kem"),
                      ("if g != 0 { e = make_ecdh(", "ecdh"),
                      ("if wanted {", "fallback"),
                      ("let shared, okx = shared_secret(c, m[", "shared"),
                      ("let e = server_chain_error(cfg, c.chain," if reparse else "let e = server_chain_error_leaf(cfg, c.chain,", "chain"),
                      ("let leaf, el = x509::parse(c.chain[..ct.end]);", "expiry"),
                      ("let leaf, e = x509::parse(c.chain[..ct.end]);", "cv_leaf"),
                      ("if x509::verify_scheme(c.peer_leaf,", "cert_verify"),
                      ("if x509::verify_scheme(leaf,", "cert_verify")],
        "record": [("let tag = if k.suite.aead == AEAD_AES_GCM {", "seal"),
                   ("let ok = if k.suite.aead == AEAD_AES_GCM {", "open_aead"),
                   ("dst.append(rec[5..rec.len - 16]);", "record_copy_into"),
                   ("out.append(rec[5..rec.len - 16]);", "record_copy")],
        "http1": [("if direct && !d.encoded { sink.append(data[i..]); }", "body_copy_all"),
                  ("if direct && !d.encoded { sink.append(data[i..i + n]); }", "body_copy")],
    }
    if driver_costs:
        markers["trust"].extend([
            ("if linux::directory(path, dir)", "ca_directory"),
            ("let opened = linux::open_readonly(dir, leaf, file);", "ca_open"),
            ("let closed = linux::close(dir);", "ca_close_dir"),
            ("if linux::stat(file, info)", "ca_stat"),
        ])
        markers["worker_http"].extend([("state = https::again(c,", "again_total"), ("if !ddhost::drive(", "drive")])
        markers["worker_tcp"].append(("let ok = pump(lease,", "pump"))
    for name, points in markers.items():
        path = build / (name + ".goose")
        text = path.read_text()
        imports = "import costs;\n" + ("" if "import os;" in text else "import os;\n")
        text = text.replace("import std;", imports + "import std;")
        if name == "handshake":
            if borrow:
                text = surround(text, "if full > 0 {", "",
                                "costs::direct_records++; costs::direct_bytes += full;")
            else:
                text = surround(text, "            if dn > 0 {", "",
                                "                costs::direct_records++; costs::direct_bytes += dn;")
            text = surround(text, "        if t == CT_APPLICATION_DATA {", "",
                            "            costs::app_records++; costs::app_bytes += app.len - base;")
        for index, (marker, counter) in enumerate(points):
            metric = ("record_copy" if counter == "record_copy_into"
                      else "body_copy" if counter == "body_copy_all"
                      else counter)
            before = f"let tick{index} = clock_ns();"
            after = f"costs::{metric} += clock_ns() - tick{index};"
            if counter in ("chain_sig", "cert_verify"):
                before = f"costs::phase = {1 if counter == 'chain_sig' else 2}; " + before
                after += " costs::phase = 0;"
            if counter == "feed":
                before = "let negotiating = c.state == https::HANDSHAKE; " + before
                after = (f"if negotiating {{ costs::handshake_feed += clock_ns() - tick{index}; }} "
                         f"else {{ costs::body_feed += clock_ns() - tick{index}; }}")
            if counter == "poll":
                after += " costs::polls++;"
            if marker.startswith("let n = linux::read"):
                after += " costs::socket_reads++;"
            if counter == "stage_copy":
                after += " costs::staged_bytes += rec.len;"
            if counter == "app_copy":
                after += " costs::app_records++; costs::app_bytes += payload.len;"
            if counter == "open_aead":
                after += " costs::opens++;"
            if counter == "record_copy":
                after += " costs::record_bytes += out.len;"
            if counter == "record_copy_into":
                after += " costs::record_bytes += dst.len - base;"
            if counter == "body_copy":
                after += (" costs::body_appends++;"
                          " costs::body_bytes += n;")
            if counter == "body_copy_all":
                after += (" costs::body_appends++;"
                          " costs::body_bytes += data.len - i;")
            if counter == "issuer_scan":
                begin = text.index("\n", text.index(marker)) + 1
                marker = text[begin:text.index("    return out;", begin)].rstrip()
                single_sig = "fn pool_single_issuer_off(p: const CertPool&, c: const Cert&) -> i64 {\n"
                if text.count(single_sig) != 1:
                    raise ValueError("check single-issuer scan boundary")
                s_start = text.index(single_sig) + len(single_sig)
                s_end = text.index("    return found;\n}", s_start)
                s_body = text[s_start:s_end]
                s_early = "        if found >= 0 { return -2; }"
                if s_body.count(s_early) != 1:
                    raise ValueError("check single-issuer multi-match return")
                s_body = (f"    let single_tick = clock_ns();\n"
                          + s_body.replace(s_early,
                                           "        if found >= 0 { costs::issuer_scan += clock_ns() - single_tick; return -2; }")
                          + "    costs::issuer_scan += clock_ns() - single_tick;\n")
                text = text[:s_start] + s_body + text[s_end:]
            elif counter == "issuer":
                for line_pat in ("let root, re = parse(pool_der_at(roots, single_off));",
                                 "let root = pool_cert(roots, ri);"):
                    hits = [l for l in text.splitlines() if l.strip() == line_pat]
                    if len(hits) != 2:
                        raise ValueError(f"check issuer lookup {line_pat}")
                    text = text.replace(hits[0], f"{before}\n{hits[0]}\n{after}")
                continue
            elif counter == "expiry":
                if not reparse:
                    if text.count("c.peer_not_after = expiry;") != 1:
                        raise ValueError("missing verified expiry assignment")
                    continue
                marker = "        " + marker + "\n        c.peer_not_after = leaf.not_after;"
            elif counter == "kem":
                marker = ("    drbg_fill(c, c.mlkem_seed);\n"
                          "    let ek = bignum::mlkem_ek_from_seed(k, c.mlkem_seed);")
            elif counter == "fallback":
                _, block = text.split("        if wanted {\n")
                marker, _ = block.split("            c.group2 = fallback;")
                marker = marker.rstrip()
            elif counter == "cert_verify":
                line, = (l for l in text.splitlines() if l.strip().startswith(marker))
                indent = line[:len(line) - len(line.lstrip())]
                start = text.index(line)
                end = f"\n{indent}}}"
                marker = text[start:text.index(end, start)+len(end)]
            elif counter == "start":
                line, = (l for l in text.splitlines() if l.strip().startswith(marker))
                start = text.index(line)
                marker = text[start:text.index(");", start) + 2]
            elif counter in ("seal", "open_aead"):
                prefix = "    " + marker + "\n"
                end = "\n    };"
                pos = 0
                wrapped = 0
                while True:
                    start = text.find(prefix, pos)
                    if start < 0:
                        break
                    stop = text.index(end, start) + len(end)
                    block = text[start:stop]
                    repl = f"{before}\n{block}\n{after}"
                    text = text[:start] + repl + text[stop:]
                    pos = start + len(repl)
                    wrapped += 1
                if wrapped != 2:
                    raise ValueError(f"check TLS 1.3 {counter} count={wrapped}")
                continue
            else:
                line, = (line for line in text.splitlines() if line.strip().startswith(marker))
                marker = line
            text = surround(text, marker, before, after)
        path.write_text(text)
    for name, begin, end, metric in [
        ("worker_tcp", "    var recs: u8[24] =", "\n    loop {", "poll_setup"),
        ("worker_tcp", "    let want_rx: i64 =", "\n    loop {", "socket_setup"),
        ("https", "    http1::reset(c.response);\n    c.response.head", "\n    if !tls::send(", "http_reset"),
        ("worker_tcp", "        if c.state >= 0 && !coding::consume", "\n        let ok, received =", "content"),
        ("worker_http", "    res.status = c.response.status;", "\n    return true;", "to_reply"),
    ]:
        path = build / (name+".goose")
        text = path.read_text()
        at = text.index(begin)
        span = text[at:text.index(end, at)]
        path.write_text(surround(text, span, f"let {metric}_begin = clock_ns();",
                                 f"costs::{metric} += clock_ns() - {metric}_begin;"))
    tcp = build / "worker_tcp.goose"
    text = tcp.read_text()
    select = "    if !coding::select_coding(body, c)"
    if text.count(select) != 1 or text.count("return receive(") != 4:
        raise ValueError("review content selection")
    text = text.replace(select, "    let readers = clock_ns();\n" + select)
    tcp.write_text(text.replace("return receive(", "costs::reader_setup += clock_ns() - readers; return receive("))
    worker = build / "bench_worker.goose"
    text = worker.read_text()
    w_imports = "import costs;\n" + ("" if "import os;" in text else "import os;\n")
    text = text.replace("import std;", w_imports + "import std;")
    init_line, = (line for line in text.splitlines() if line.strip() == "var c = https::Client {};")
    text = surround(text, init_line, "    let init_tick = clock_ns();",
                    "    costs::init_client += clock_ns() - init_tick;")
    line, = (line for line in text.splitlines() if line.strip().startswith("if !sb.sock { flush_stdout(); }"))
    worker.write_text(surround(text, line, "", "costs::report();"))
    if driver_costs:
        driver(build)


def check_record_paths(data):
    """Complete input avoids staging. Fragments must still take both copies."""
    assert (data["direct_records"] > 0) == (data["direct_bytes"] > 0)
    assert (data["receive_copy"] > 0) == (data["stage_copy"] > 0) == (data["staged_bytes"] > 0)
    assert data["direct_bytes"] + data["staged_bytes"] >= data["record_bytes"] > 0
