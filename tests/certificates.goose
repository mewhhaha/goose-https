// Focused TLS 1.3 boundary test. The loopback tests exercise real records.
import std;
import os;
import handshake;
import schedule;
import tls;
import x509;

fn file(index: i64) -> u8[>..] {
    var path: u8[>..] = [];
    arg(index, path);
    var bytes: u8[>..] = [];
    assert(read_file(path[..], bytes));
    return bytes;
}

fn check(roots: const u8[:], chain: const u8[:], cv: const u8[:], altered: bool,
         expected_error: i64, expected_alert: u8) {
    var c = tls::new_conn(false, 0);
    let cfg = tls::client_config("fixture.test", roots);
    assert(cfg.verify && !cfg.system_roots);
    c.version = tls::VERSION_TLS13;
    c.chain.append(chain);
    var out: u8[>..] = [];
    let status = tls::check_server_chain(c, cfg, out);
    if expected_error != 0 {
        assert(status != 0 && tls::failed(c) && c.error == expected_error);
        assert(!c.peer_verified && c.peer_not_after == 0);
        return;
    }
    assert(status == 0 && c.peer_verified && out.len == 0);
    let leaf, error = x509::parse(chain);
    assert(error == x509::OK && c.peer_not_after == leaf.not_after && c.peer_not_after > 0);
    tls::transcript_add(c.th, "fixture transcript");
    if altered { tls::transcript_add(c.th, "!"); }
    let result = tls::peer_certificate_verify(c, cv, out);
    if expected_alert == 0 {
        assert(result == 0 && !tls::failed(c) && out.len == 0);
    } else {
        assert(result != 0 && tls::failed(c) && c.alert == expected_alert);
        if expected_alert == tls::ALERT_BAD_CERTIFICATE { assert(c.error == x509::ERR_KEY_USAGE); }
    }
    tls::wipe(c);
}

fn main() {
    let roots = file(1);
    let leaf = file(2);
    var cv = file(3);
    check(roots, leaf, cv, false, 0, 0);
    check(leaf, leaf, cv, false, 0, 0);
    check(roots, file(4), cv, false, x509::ERR_BAD_SIGNATURE, 0);
    check(roots, file(5), cv, false, x509::ERR_EXTENDED_KEY_USAGE, 0);
    check(roots, file(6), cv, false, 0, tls::ALERT_BAD_CERTIFICATE);
    check(roots, leaf, cv, true, 0, tls::ALERT_DECRYPT_ERROR);
    cv[cv.len-1] ^= 1;
    check(roots, leaf, cv, false, 0, tls::ALERT_DECRYPT_ERROR);
    print("ok verified leaf expiry, issuer, EKU, digitalSignature and signed TLS transcript");
}
