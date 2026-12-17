"""Insert monotonic clocks into disposable benchmark sources only."""
from pathlib import Path
import struct

TIMES = ("start", "hello", "connect", "poll", "io", "handshake_feed", "body_feed",
         "trust_read", "init_client", "roots", "kem", "ecdh", "fallback",
         "shared", "chain", "cert_verify", "seal", "open_aead", "record_copy", "body_copy", "content", "to_reply")
# TLS on this fixture authenticates one leaf with one ECDSA root, then
# verifies CertificateVerify with the leaf. Track the call sites separately.
SIGNATURE = ("curve", "der", "decode", "scalars", "generator_mul", "peer_mul", "affine")
TIMES += ("leaf", "issuer_scan", "issuer", "path", "chain_sig", "expiry", "cv_leaf")
TIMES += tuple(f"{phase}_{stage}" for phase in ("ca", "cv") for stage in SIGNATURE)
COUNTS = ("record_bytes", "body_appends", "body_bytes", "key_copies", "cert_parses",
          "ca_checks", "cv_checks")
FRAME = struct.Struct(f"<{len(TIMES)+len(COUNTS)}Q")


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


def signatures(build):
    for module, points in {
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
    }.items():
        path = build / (module + ".goose")
        text = path.read_text().replace("import std;", "import std;\nimport costs;\nimport os;")
        if module == "ec":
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


def stage(build, *, reparse):
    # Generate both sides of the fixed-width frame from the same ordered schema.
    counters = TIMES + COUNTS
    template = Path(__file__).with_name("costs.goose").read_text()
    (build / "costs.goose").write_text(template.replace(
        "// DECLARE", "\n".join(f"var {key}: i64 = 0;" for key in counters)).replace(
        "// WRITE", "\n".join(f"binary::write_u64le(frame, {key} as u64); {key} = 0;"
                              for key in counters)))

    signatures(build)
    for name, points in {
        "worker_http": [("if !ddhost::trust(mode[..], lease)", "trust_read"),
                        ("var c = https::Client", "init_client"),
                        ("https::start_pool(", "start")],
        "https": [("tls::client_start(", "hello"),
                  ("c.cfg = tls::client_config_pool(", "roots")],
        "worker_tcp": [("let fd = if lease.fd", "connect"),
                       ("let count = linux::wait(", "poll"),
                       ("let n = linux::write(", "io"),
                       ("let n = linux::read(", "io"),
                       ("https::feed(", "feed")],
        "pool": [("fn pool_issuers(", "issuer_scan")],
        "verify": [("let leaf, e = parse(leaf_der);", "leaf"),
                   ("let root = pool_cert(roots, ri);", "issuer"),
                   ("let se = check_signature(top, root);", "chain_sig"),
                   ("let pe = check_path(root, chain,", "path")],
        "handshake": [("let ek, dk = bignum::mlkem_keys_from_seed(", "kem"),
                      ("if g != 0 { e = make_ecdh(", "ecdh"),
                      ("if wanted {", "fallback"),
                      ("let shared, okx = shared_secret(c, m[", "shared"),
                      ("let e = server_chain_error(cfg, c.chain,", "chain"),
                      ("let leaf, el = x509::parse(c.chain[..ct.end]);", "expiry"),
                      ("let leaf, e = x509::parse(c.chain[..ct.end]);", "cv_leaf"),
                      ("if x509::verify_scheme(leaf,", "cert_verify")],
        "record": [("let tag = if k.suite.aead == AEAD_AES_GCM {", "seal"),
                   ("let ok = if k.suite.aead == AEAD_AES_GCM {", "open_aead"),
                   ("out.append(rec[5..rec.len - 16]);", "record_copy")],
        "http1": [("d.body.append(data[i..i + n]);", "body_copy")],
    }.items():
        path = build / (name + ".goose")
        text = path.read_text()
        imports = "import costs;\n" + ("" if "import os;" in text else "import os;\n")
        text = text.replace("import std;", imports + "import std;")
        for index, (marker, counter) in enumerate(points):
            before = f"let tick{index} = clock_ns();"
            after = f"costs::{counter} += clock_ns() - tick{index};"
            if counter in ("chain_sig", "cert_verify"):
                before = f"costs::phase = {1 if counter == 'chain_sig' else 2}; " + before
                after += " costs::phase = 0;"
            if counter == "feed":
                before = "let negotiating = c.state == https::HANDSHAKE; " + before
                after = (f"if negotiating {{ costs::handshake_feed += clock_ns() - tick{index}; }} "
                         f"else {{ costs::body_feed += clock_ns() - tick{index}; }}")
            if counter == "record_copy":
                after += " costs::record_bytes += out.len;"
            if counter == "body_copy":
                after += (" costs::body_appends++;"
                          " costs::body_bytes = d.body.len;")
            if counter == "issuer_scan":
                begin = text.index("\n", text.index(marker)) + 1
                marker = text[begin:text.index("    return out;", begin)].rstrip()
            elif counter == "expiry":
                if not reparse:
                    if text.count("c.peer_not_after = expiry;") != 1:
                        raise ValueError("missing verified expiry assignment")
                    continue
                marker = "        " + marker + "\n        c.peer_not_after = leaf.not_after;"
            elif counter == "kem":
                marker = ("    drbg_fill(c, c.mlkem_seed);\n"
                          "    let ek, dk = bignum::mlkem_keys_from_seed(k, c.mlkem_seed);")
            elif counter == "fallback":
                _, block = text.split("        if wanted {\n")
                marker, _ = block.split("            c.group2 = fallback;")
                marker = marker.rstrip()
            elif counter in ("seal", "open_aead", "cert_verify"):
                end = "\n    }" if counter == "cert_verify" else "\n    };"
                start = text.index("    " + marker + ("\n" if counter != "cert_verify" else ""))
                marker = text[start:text.index(end, start)+len(end)]
            else:
                line, = (line for line in text.splitlines() if line.strip().startswith(marker))
                marker = line
            text = surround(text, marker, before, after)
        path.write_text(text)
    for name, begin, end, metric in [
        ("worker_tcp", "        if c.state >= 0 && !coding::drain_content", "\n    }\n}", "content"),
        ("worker_http", "    if res.decoded { res.body.append", "\n    return true;", "to_reply"),
    ]:
        path = build / (name+".goose")
        text = path.read_text()
        at = text.index(begin)
        span = text[at:text.index(end, at)]
        path.write_text(surround(text, span, "let copy_begin = clock_ns();",
                                 f"costs::{metric} += clock_ns() - copy_begin;"))
    worker = build / "bench_worker.goose"
    text = worker.read_text().replace("import std;", "import std;\nimport costs;")
    line, = (line for line in text.splitlines() if line.strip().startswith("write_stdout(res.body"))
    worker.write_text(surround(text, line, "", "costs::report();"))
