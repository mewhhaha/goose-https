"""Call-site timing on the verified B17 peer. No transcript or key material leaves the worker."""
from hashlib import sha256
from math import isfinite
from statistics import median

# B17 never accepts a PSK, issues a ticket or requests a client certificate.
# All of these spans are disjoint on a successful measured exchange.
TIMERS = ("hs_keys", "app_keys", "resume_keys", "server_finished", "client_finished",
          "read_hs", "write_hs", "write_app", "read_app", "wipe_keys")
FRESH = ("init_client", "hello", "shared", *TIMERS)
FRESH_DETAIL = (*FRESH, "kem", "ecdh", "schedule_total", "install_total", "finished_total", "setup_total")
DETAIL = (*FRESH_DETAIL, "connect", "tls_total", "driver_only", "remaining")
SCHEDULE = ("hs_keys", "app_keys", "resume_keys")
INSTALL = ("read_hs", "write_hs", "write_app", "read_app")
FINISH = ("server_finished", "client_finished")
# Do not count the transport or any outer parent of seal/open again.
DRIVER_ONLY = ("trust_read", "connect", "socket_setup", "poll", "io", "command", "emit")
HANDSHAKE_SHA = "0f333a282aad94e83bb6dfabfc87fe8c38c5164c4880f93c031e052d9300762b"


def stage(path):
    """Wrap calls only in the temporary worker, before other instrumentation."""
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != HANDSHAKE_SHA:
        raise ValueError("review TLS call boundaries for this revision")
    source = raw.decode()
    # Restrict repeated spellings to the client functions. Record
    # installation excludes placeholder keys used at construction or wipe.
    points = (
        ("client_server_hello", "hs_keys", "c.sch = schedule(", "schedule_handshake("),
        ("client_server_hello", "read_hs", "c.read = record_keys(s, c.sch.s_hs);", ""),
        ("client_finished", "server_finished", "if !finished_ok(", "    }"),
        ("client_finished", "app_keys", "schedule_master(", ""),
        ("client_finished", "write_hs", "c.write = record_keys(c.suite, c.sch.c_hs);", ""),
        ("client_finished", "client_finished", "let fin_n = finished_data_into(", ""),
        ("client_finished", "resume_keys", "schedule_resumption(", ""),
        ("client_finished", "write_app", "c.write = record_keys(c.suite, c.sch.c_ap);", ""),
        ("client_finished", "read_app", "c.read = record_keys(c.suite, c.sch.s_ap);", ""),
        ("close", "wipe_keys", "if c.state == ST_CLOSED { wipe(c); }", ""),
    )
    assert len(points) == len(TIMERS) and set(TIMERS) == {key for _, key, _, _ in points}
    for owner, key, start, end in points:
        method = owner + ("<F>" if owner == "client_finished" else "")
        begin = source.index(f"fn {method}(")
        limit = source.index("\n}", begin)
        pos = source.index("    "+start, begin, limit)
        last = source.index(end, pos, limit) if end else pos
        stop = source.index("\n", last)
        if stop > limit:
            raise ValueError(f"review TLS span {key}")
        source = (source[:pos] + f"    let prof_{key} = clock_ns();\n" + source[pos:stop]
                  + f"\n    costs::{key} += clock_ns() - prof_{key};" + source[stop:])
    path.write_text(source)


def partition(row, fresh):
    """Subtract disjoint spans before computing any quantile. All times are ns."""
    assert all(value >= 0 for value in row.values())
    assert all((row[k] > 0) == fresh for k in (*FRESH, "kem", "ecdh", "chain_sig", "cert_verify"))
    assert min(row["seal"], row["open_aead"], row["trust_read"]) > 0
    assert row["kem"] + row["ecdh"] + row["fallback"] <= row["hello"] <= row["start"]
    assert row["init_client"] <= row["dispatch"]
    assert row["wipe_keys"] <= row["body_feed"]
    data = dict(row)
    data["schedule_total"] = sum(row[k] for k in SCHEDULE)
    data["install_total"] = sum(row[k] for k in INSTALL)
    data["finished_total"] = sum(row[k] for k in FINISH)
    signature = row["chain_sig"] + row["cert_verify"]
    record = row["open_aead"] + row["seal"]
    inside = (data["schedule_total"] + data["install_total"] + data["finished_total"]
              + row["shared"] + signature)
    assert inside <= row["handshake_feed"]
    data["setup_total"] = sum(row[k] for k in FRESH)
    data["tls_total"] = data["setup_total"] + signature + record
    data["driver_only"] = sum(row[k] for k in DRIVER_ONLY)
    data["remaining"] = row["worker_total"] - data["tls_total"] - data["driver_only"]
    assert data["remaining"] >= 0
    return data


def summary(rows, keep):
    samples = [partition(row, not keep) for row in rows]
    return [f"{k}={median(s[k] for s in samples)/1000:.3f}" for k in DETAIL]


def read(line, parent, fresh):
    fields = line.split()[2:]
    assert len(fields) == len(DETAIL)
    data = {k:float(v) for k,v in (f.split("=") for f in fields)}
    assert tuple(data) == DETAIL and all(isfinite(x) and x >= 0 for x in data.values())
    assert all((data[k] > 0) == fresh for k in FRESH_DETAIL)
    for name, keys in (("schedule_total", SCHEDULE), ("install_total", INSTALL), ("finished_total", FINISH),
                       ("setup_total", FRESH)):
        assert max(data[k] for k in keys) <= data[name] <= data["setup_total"]
    assert max(data["kem"], data["ecdh"]) <= data["hello"] == parent["hello"]
    assert data["shared"] == parent["shared"]
    assert max(data["setup_total"], parent["combined_p50"]) <= data["tls_total"] <= parent["worker_total"]
    clocks = parent | data
    assert max(clocks[k] for k in DRIVER_ONLY) <= data["driver_only"] <= parent["worker_total"]
    if not fresh:
        assert data["tls_total"] == parent["combined_p50"]
    assert data["remaining"] <= parent["worker_total"]
    return data
