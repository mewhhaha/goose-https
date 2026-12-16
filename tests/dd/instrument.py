"""Insert monotonic clocks into disposable benchmark sources only."""
from pathlib import Path
import struct

TIMES = ("start", "hello", "connect", "poll", "io", "handshake_feed", "body_feed",
         "trust_read", "init_client", "roots", "kem", "ecdh", "fallback",
         "shared", "chain", "cert_verify", "seal", "open_aead", "record_copy", "body_copy")
COUNTS = ("record_bytes", "body_appends", "body_bytes")
FRAME = struct.Struct(f"<{len(TIMES)+len(COUNTS)}Q")


def surround(text, marker, before, after):
    if text.count(marker) != 1:
        raise ValueError(f"check timing boundary {marker}")
    return text.replace(marker, f"{before}\n{marker}\n{after}")


def stage(build):
    # Generate both sides of the fixed-width frame from the same ordered schema.
    counters = TIMES + COUNTS
    template = Path(__file__).with_name("costs.goose").read_text()
    (build / "costs.goose").write_text(template.replace(
        "// DECLARE", "\n".join(f"var {key}: i64 = 0;" for key in counters)).replace(
        "// WRITE", "\n".join(f"binary::write_u64le(frame, {key} as u64); {key} = 0;"
                              for key in counters)))

    for name, points in {
        "worker_http": [("if !ddhost::trust(roots)", "trust_read"),
                        ("var c = https::Client", "init_client"),
                        ("https::start(", "start")],
        "https": [("tls::client_start(", "hello"),
                  ("let roots, ok = x509::pool_of(", "roots")],
        "worker_tcp": [("let fd = linux::start_connect(", "connect"),
                       ("let count = linux::wait(", "poll"),
                       ("let n = linux::write(", "io"),
                       ("let n = linux::read(", "io"),
                       ("https::feed(", "feed")],
        "handshake": [("let ek, dk = bignum::mlkem_keys_from_seed(", "kem"),
                      ("if g != 0 { e = make_ecdh(", "ecdh"),
                      ("if wanted {", "fallback"),
                      ("let shared, okx = shared_secret(c, m[", "shared"),
                      ("let e = server_chain_error(cfg, c.chain,", "chain"),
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
            if counter == "feed":
                before = "let negotiating = c.state == https::HANDSHAKE; " + before
                after = (f"if negotiating {{ costs::handshake_feed += clock_ns() - tick{index}; }} "
                         f"else {{ costs::body_feed += clock_ns() - tick{index}; }}")
            if counter == "record_copy":
                after += " costs::record_bytes += out.len;"
            if counter == "body_copy":
                after += (" costs::body_appends++;"
                          " costs::body_bytes = d.body.len;")
            if counter == "kem":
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
    worker = build / "bench_worker.goose"
    text = worker.read_text().replace("import std;", "import std;\nimport costs;")
    line, = (line for line in text.splitlines() if line.strip().startswith("write_stdout(res.body"))
    worker.write_text(surround(text, line, "", "costs::report();"))
