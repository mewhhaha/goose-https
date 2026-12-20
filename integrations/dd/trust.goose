// Worker-local trust. Only the supervisor selects the policy, path and
// filesystem grant. Publication assumes one active dispatch per worker.
namespace trustsource;
import std;
import os;
import base64;
import linux.file;
import x509;
import asn1;
import ec;
import rsa;
import verify;
import pool;

const MAX_PEM: i64 = 1048576;
const MAX_CERT: i64 = 65536;
const MAX_ROOTS: i64 = 512;

// Success with an empty output means the host checked every prior byte
// and EOF on this same open file. Ordinary builds always return the PEM.
fn read_snapshot(file: linux::File&, pem: u8[>..]&, prior: const u8[:]) -> bool {
    var info = linux::FileStat {};
    if linux::stat(file, info) != 0 { return false; }
    if info.size <= 0 || info.size > MAX_PEM || pem.len != 0 { return false; }
    // OPTIONAL_FILE_EQUAL
    return read_extent(file, info.size, pem);
}

fn read_extent(file: linux::File&, size: i64, pem: u8[>..]&) -> bool {
    // Require EOF at the announced size. Administrators must replace the
    // immutable file atomically. This cannot detect same-size in-place edits.
    // Match the runner's 4 KiB read limit. Probe one byte beyond the
    // announced extent, including an extra read at exact page multiples.
    if size <= 0 || size > MAX_PEM || pem.len != 0 { return false; }
    var page: u8[4096] = [0; 4096];
    var pos: i64 = 0;
    loop {
        let left = size - pos;
        let want = min(page.len, left + 1);
        let n, rc = linux::read_at(file, pos, page[..want]);
        if rc != 0 || n != min(left, page.len) {
            pem.clear();
            return false;
        }
        pem.append(page[..n]);
        if n < want { return true; }
        pos += n;
    }
}

// A self-signature is metadata on an out-of-band trust anchor. Some
// Debian roots carry sha1WithRSAEncryption. Recognize only its exact
// AlgorithmIdentifier here. Never admit SHA-1 for a certificate link.
fn historical_label(cert: const x509::Cert&) -> bool {
    let der = cert.der[..];
    let tag, ok = asn1::read(der, cert.tbs.end, cert.sig.start);
    if !ok || tag.end != cert.sig.start { return false; }
    let parts, valid = asn1::children_of(der, tag, asn1::SEQUENCE);
    return valid && parts.len == 2 && asn1::oid_is(der, parts[0], "1.2.840.113549.1.1.5") &&
           asn1::read_null(der, parts[1]);
}

fn installed_anchor(cert: const x509::Cert&, now: i64) -> bool {
    // check_issuer reports expiry before usage. Require the structural
    // CA checks on EVERY entry, even if no chain will ever select it.
    if !x509::self_issued(cert) || !cert.has_basic_constraints || !cert.is_ca ||
       cert.not_before > cert.not_after || cert.unknown_critical ||
       (cert.has_key_usage && (cert.key_usage & x509::KU_KEY_CERT_SIGN) == 0) ||
       x509::eku_surviving(cert, x509::EKU_SERVER_AUTH) == 0 { return false; }
    let check = x509::check_issuer(cert, now, 0, x509::EKU_SERVER_AUTH);
    if check != x509::OK && check != x509::ERR_EXPIRED { return false; }
    let signature, valid = x509::key_bytes(cert.der[..], cert.sig);
    if !valid || signature.len == 0 { return false; }
    if cert.key_type == x509::KEY_RSA {
        if cert.sig_alg != x509::SIG_RSA_PKCS1 && !historical_label(cert) { return false; }
        let key, ok = x509::rsa_public_key(cert);
        return ok && bignum::rsa_bits(key) >= 2048 && signature.len == bignum::rsa_size(key);
    }
    if cert.sig_alg != x509::SIG_ECDSA ||
       (cert.key_type != x509::KEY_EC_P256 && cert.key_type != x509::KEY_EC_P384 &&
        cert.key_type != x509::KEY_EC_P521) { return false; }
    let bytes, ok = x509::key_bytes(cert.der[..], cert.key);
    if !ok { return false; }
    let curve = x509::curve_of_key(cert.key_type);
    let _, point_ok = bignum::ec_decode(curve, bytes[..]);
    let _, sig_ok = bignum::ecdsa_sig_from_der(curve, signature[..]);
    return point_ok && sig_ok;
}

// Goose transfers plain globals into isolated workers. Store the exact
// source key separately, and publish the time bounds and pool together.
struct Snapshot {
    installed: bool = false,
    generation: i64 = 0,
    loaded: i64 = 0,
    checked_at: i64 = 0,
    reuse_until: i64 = 9223372036854775807,
    valid_from: i64 = 0,
    valid_until: i64 = 9223372036854775807,
    pool: x509::CertPool = x509::new_pool(),
}

// Equality of the full bytes matters even when inode metadata is reused.
// An expired D6 entry remains subject to verification on the selected path.
fn current(s: const Snapshot&, now: i64) -> bool {
    return now > 0 && now >= s.valid_from && now <= s.valid_until && x509::pool_len(s.pool) > 0;
}

fn append_ca(encoded: const u8[:], now: i64, pending: Snapshot&) -> bool {
    var der: u8[>..] = [];
    if encoded.len == 0 || !base64::decode(der, encoded) || der.len > MAX_CERT { return false; }
    var canonical: u8[>..] = [];
    base64::encode(canonical, der[..]);
    if canonical[..] != encoded { return false; }
    let cert, rc = x509::parse(der[..]);
    if rc != x509::OK { return false; }
    if pending.installed {
        if !installed_anchor(cert, now) { return false; }
    } else if x509::check_issuer(cert, now, 0, x509::EKU_SERVER_AUTH) != x509::OK { return false; }
    // Even unrelated live anchors conservatively bound the lease.
    if cert.not_after >= now { pending.reuse_until = min(pending.reuse_until, cert.not_after); }
    pending.valid_from = max(pending.valid_from, cert.not_before);
    if !pending.installed { pending.valid_until = min(pending.valid_until, cert.not_after); }
    return x509::pool_add_cert(pending.pool, cert);
}

// Deliberately narrower than a general PEM reader. Never skip a block or
// expose a partial trust set. TLS still validates the entire selected path.
fn parse_bundle(pem: const u8[:], now: i64, pending: Snapshot&) -> bool {
    var encoded: u8[>..] = [];
    var inside = false;
    var count: i64 = 0;
    var pos: i64 = 0;
    if now <= 0 || x509::pool_len(pending.pool) != 0 || pem.len > MAX_PEM { return false; }
    while pos < pem.len {
        var lf = pos;
        while lf < pem.len && pem[lf] != '\n' { lf += 1; }
        var end = lf;
        if lf < pem.len && end > pos && pem[end-1] == '\r' { end -= 1; }
        let line = pem[pos..end];
        pos = lf + 1;
        if !inside {
            // Some installed PEM bundles label each certificate with a comment.
            if line.len == 0 || (pending.installed && line[0] == '#') { continue; }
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
    return !inside && count > 0;
}

fn read_source(path: const u8[:], leaf: const u8[:], pem: u8[>..]&, prior: const u8[:] = "") -> bool {
    var dir = linux::Directory {};
    var file = linux::File {};
    if linux::directory(path, dir) != 0 { return false; }
    let opened = linux::open_readonly(dir, leaf, file);
    let closed = linux::close(dir);
    if opened != 0 { return false; }
    let ok = closed == 0 && read_snapshot(file, pem, prior);
    return linux::close(file) == 0 && ok;
}

// A trusted explicit directory always wins. Otherwise the supervisor
// specifies one layout. The test host can relocate /etc inside its grant.
fn select_source(directory: u8[>..]&, leaf: u8[>..]&, installed: bool,
                 explicit_dir: const u8[:], layout: const u8[:], etc: const u8[:]) -> bool {
    if explicit_dir.len > 0 {
        directory.append(explicit_dir);
    } else {
        if !installed || etc.len == 0 { return false; }
        directory.append(etc);
        if layout == "debian" { directory.append("/ssl/certs"); }
        else if layout == "rhel" {
            directory.append("/pki/ca-trust/extracted/pem");
            leaf.append("tls-ca-bundle.pem");
            return true;
        } else { return false; }
    }
    leaf.append("ca-certificates.crt");
    return true;
}

var scratch_dir: u8[>..] = [];
var scratch_leaf: u8[>..] = [];
var scratch_pem: u8[>..] = [];

fn acquire(s: Snapshot&, key: u8[>..]&, explicit_dir: const u8[:], installed: bool,
           layout: const u8[:], etc: const u8[:]) -> bool {
    scratch_pem.clear();
    if explicit_dir.len > 4095 || etc.len > 4095 { return false; }
    if explicit_dir.len > 0 {
        let leaf = "ca-certificates.crt";
        let split = explicit_dir.len + 21;
        let candidate = s.installed == installed && key.len > split &&
                        key[..explicit_dir.len] == explicit_dir &&
                        key[explicit_dir.len..split] == "\0ca-certificates.crt\0";
        if !read_source(explicit_dir, leaf, scratch_pem, if candidate { key[split..] } else { "" }) {
            return false;
        }
        let now = time_ns() / 1000000000;
        if candidate && (scratch_pem.len == 0 || key[split..] == scratch_pem[..]) {
            if now >= s.loaded && now <= s.reuse_until {
                s.checked_at = now;
                return current(s, now);
            }
            if scratch_pem.len == 0 { scratch_pem.append(key[split..]); }
        }
        var next = Snapshot {};
        next.installed = installed;
        next.loaded = now;
        next.generation = s.generation + 1;
        if !parse_bundle(scratch_pem[..], now, next) { return false; }
        let ready = time_ns() / 1000000000;
        if !current(next, ready) { return false; }
        next.checked_at = ready;
        s = copy(next);
        key.clear();
        key.append(explicit_dir);
        key.append("\0ca-certificates.crt\0");
        key.append(scratch_pem[..]);
        return true;
    }
    scratch_dir.clear();
    scratch_leaf.clear();
    if !select_source(scratch_dir, scratch_leaf, installed, explicit_dir, layout, etc) ||
       scratch_dir.len > 4095 { return false; }
    let path_len = scratch_dir.len;
    // Paths contain no NUL. Delimit the exact source before its bytes.
    scratch_dir.push(0);
    scratch_dir.append(scratch_leaf[..]);
    scratch_dir.push(0);
    let split = scratch_dir.len;
    let leaf = scratch_dir[path_len + 1..split - 1];
    let candidate = s.installed == installed && key.len > split && key[..split] == scratch_dir[..];
    if !read_source(scratch_dir[..path_len], leaf, scratch_pem, if candidate { key[split..] } else { "" }) {
        return false;
    }
    let now = time_ns() / 1000000000;
    if candidate && (scratch_pem.len == 0 || key[split..] == scratch_pem[..]) {
        if now >= s.loaded && now <= s.reuse_until {
            s.checked_at = now;
            return current(s, now);
        }
        // Time crossed a validity boundary. Reparse the just-checked bytes.
        if scratch_pem.len == 0 { scratch_pem.append(key[split..]); }
    }
    var next = Snapshot {};
    next.installed = installed;
    next.loaded = now;
    next.generation = s.generation + 1;
    if !parse_bundle(scratch_pem[..], now, next) { return false; }
    let ready = time_ns() / 1000000000;
    if !current(next, ready) { return false; }
    next.checked_at = ready;
    // One serial owner. No call out to consumers until publication.
    key.clear();
    key.append(scratch_dir[..]);
    key.append(scratch_pem[..]);
    s = copy(next);
    return true;
}

fn refresh(s: Snapshot&, key: u8[>..]&, explicit_dir: const u8[:], installed: bool,
           layout: const u8[:] = "", etc: const u8[:] = "/etc") -> bool {
    if acquire(s, key, explicit_dir, installed, layout, etc) { return true; }
    let previous = s.generation;
    s = Snapshot { generation: previous, .. };
    key.clear();
    return false;
}
