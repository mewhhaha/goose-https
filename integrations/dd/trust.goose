// Explicit Linux CA snapshot for the trusted host. The grant and directory
// come from the supervisor. No request, environment or default search paths.
namespace trustsource;
import std;
import os;
import base64;
import linux.file;
import x509;
import verify;

const MAX_PEM: i64 = 1048576;
const MAX_CERT: i64 = 65536;
const MAX_ROOTS: i64 = 512;

fn read_snapshot(file: linux::File&, pem: u8[>..]&) -> bool {
    var info = linux::FileStat {};
    if linux::stat(file, info) != 0 || info.size <= 0 || info.size > MAX_PEM { return false; }
    // Require EOF at the announced size. Administrators must replace the
    // immutable file atomically. This cannot detect same-size in-place edits.
    pem.resize(info.size + 1, 0);
    let n, rc = linux::read_at(file, 0, pem[..]);
    if rc != 0 || n != info.size { return false; }
    pem.resize(n);
    return true;
}

fn append_ca(encoded: const u8[:], now: i64, pending: u8[>..]&) -> bool {
    var der: u8[>..] = [];
    if encoded.len == 0 || !base64::decode(der, encoded) || der.len > MAX_CERT { return false; }
    var canonical: u8[>..] = [];
    base64::encode(canonical, der[..]);
    if canonical[..] != encoded { return false; }
    let cert, rc = x509::parse(der[..]);
    if rc != x509::OK || x509::check_issuer(cert, now, 0, x509::EKU_SERVER_AUTH) != x509::OK {
        return false;
    }
    pending.append(der[..]);
    return true;
}

// Deliberately narrower than a general PEM reader. Never skip a block or
// expose a partial trust set. TLS still validates the entire selected path.
fn parse_bundle(pem: const u8[:], roots: u8[>..]&) -> bool {
    var pending: u8[>..] = [];
    var encoded: u8[>..] = [];
    var inside = false;
    var count: i64 = 0;
    var pos: i64 = 0;
    let now = time_ns() / 1000000000;
    if now <= 0 || roots.len != 0 || pem.len > MAX_PEM { return false; }
    while pos < pem.len {
        var lf = pos;
        while lf < pem.len && pem[lf] != '\n' { lf += 1; }
        var end = lf;
        if lf < pem.len && end > pos && pem[end-1] == '\r' { end -= 1; }
        let line = pem[pos..end];
        pos = lf + 1;
        if !inside {
            if line.len == 0 { continue; }
            if line != "-----BEGIN CERTIFICATE-----" || count >= MAX_ROOTS { return false; }
            inside = true;
            encoded.clear();
        } else if line == "-----END CERTIFICATE-----" {
            if !append_ca(encoded[..], now, pending) { return false; }
            count += 1;
            inside = false;
        } else {
            if line.len == 0 || line.len > 64 || encoded.len + line.len > ((MAX_CERT + 2) / 3) * 4 {
                return false;
            }
            encoded.append(line);
        }
    }
    if inside || count == 0 { return false; }
    roots.append(pending[..]);
    return true;
}

fn load(path: const u8[:], roots: u8[>..]&) -> bool {
    var dir = linux::Directory {};
    var file = linux::File {};
    if linux::directory(path, dir) != 0 { return false; }
    let opened = linux::open_readonly(dir, "ca-certificates.crt", file);
    let closed = linux::close(dir);
    if opened != 0 { return false; }
    var pem: u8[>..] = [];
    let ok = closed == 0 && read_snapshot(file, pem);
    if linux::close(file) != 0 || !ok { return false; }
    return parse_bundle(pem[..], roots);
}
