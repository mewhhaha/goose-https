// Staged into DD's client namespace for the opt-in worker comparison.
// The same parser supplies allowed_destination and the transfer endpoint.
// A standalone host with a separate static routing policy can opt in.
let ALLOW_CLEARTEXT = false;

fn endpoint(url: const u8[:]) -> const u8[:], i64, const u8[:] {
    let https_fast = url.len >= 8 && url[..8] == "https://";
    let plain = !https_fast && ALLOW_CLEARTEXT && ascii_starts_with_ci(url, "http://");
    if !https_fast && !plain && !ascii_starts_with_ci(url, "https://") { return "", 0, ""; }
    let start = if plain { 7 } else { 8 };
    let slash = find_byte(url, '/', start);
    if slash < 0 || !http1::valid_target(url[slash..]) { return "", 0, ""; }
    let host, port = http1::authority_parts(url[start..slash],plain,false);
    return host, port, url[slash..];
}

fn authority(url: const u8[:], dst: u8[:]) -> i64 {
    let host, port, _target = endpoint(url);
    if port == 0 { return -1; }
    var out: u8[>..] = [];
    out.append(host);
    out.push(':');
    format_int(out, port);
    if out.len > dst.len { return -1; }
    dst[..out.len].move_from(out[..]);
    return out.len;
}

// DD's header() encodes empty values as "Name;" for curl.
fn request_fields(req: const Request&, fields: u8[>..]&) -> bool {
    if req.headers.len > http1::MAX_META { return false; }
    var pos: i64 = 0;
    while pos < req.headers.len {
        let end = find_byte(req.headers[..], '\n', pos);
        if end <= pos { return false; }
        let line = req.headers[pos..end];
        if line[line.len - 1] == ';' && find_byte(line, ':', 0) < 0 {
            fields.append(line[..line.len - 1]);
            fields.push(':');
        } else { fields.append(line); }
        fields.append("\r\n");
        pos = end + 1;
    }
    return true;
}

fn send(req: const Request&, method: const u8[:], url: const u8[:], body: const u8[:], res: Response&) -> bool {
    var c = https::Client {};
    var lease = ddtcp::Lease {};
    return dispatch(req, method, url, body, res, c, lease);
}

var scratch_fields: u8[>..] = [];
var scratch_mode: u8[>..] = [];
var scratch_out: u8[>..] = [];

fn dispatch(req: const Request&, method: const u8[:], url: const u8[:], body: const u8[:],
            res: Response&, c: https::Client&, lease: ddtcp::Lease&) -> bool {
    let ok = attempt(req, method, url, body, res, c, lease);
    scratch_fields.clear();
    scratch_mode.clear();
    scratch_out.clear();
    if !ok {
        res.body.clear();
        ddtcp::release(lease, c);
    }
    return ok;
}

fn attempt(req: const Request&, method: const u8[:], url: const u8[:], body: const u8[:],
           res: Response&, c: https::Client&, lease: ddtcp::Lease&) -> bool {
    let host, port, target = endpoint(url);
    scratch_fields.clear();
    if req.follow || !req.valid || port == 0 || !request_fields(req, scratch_fields) {
        res.error.append("unsupported HTTPS request");
        return false;
    }
    // The trusted host decides before TLS starts. Never switch after an
    // attempted transfer, including on certificate and content errors.
    scratch_mode.clear();
    ddhost::mode(scratch_mode);
    let mode = scratch_mode[..];
    let installed = mode == "goose-installed";
    if !installed && lease.enabled && mode != "goose-managed" { res.error.append("invalid lease policy"); return false; }
    if !installed && mode == "deny-trust" { res.error.append("unsupported trust policy"); return false; }
    if mode == "curl" || mode == "decode" || mode == "system" {
        if !http1::valid_fields(scratch_fields[..]) || body.len > http1::MAX_BODY ||
           (method != "GET" && method != "POST" && method != "HEAD") ||
           (method != "POST" && body.len != 0) {
            res.error.append("unsupported HTTPS request");
            return false;
        }
        return legacy_send(req, method, url, body, res);
    }
    let advertise = mode == "goose-coded";
    if !installed && !advertise && mode != "goose-managed" && mode != "goose-bundle" &&
       mode != "goose-debian" && mode != "goose-rhel" && mode != "goose" {
        res.error.append("unknown transport");
        return false;
    }
    if !ddhost::trust(mode, lease) { res.error.append("missing trust roots"); return false; }
    scratch_out.clear();
    var state: i64 = 0;
    if lease.enabled && ddtcp::prepare(lease, c, host, port, target, ddhost::option(4, 65535),
                                       ddhost::snapshot.generation, ddhost::snapshot.reuse_until,
                                       ddhost::snapshot.checked_at) {
        state = https::again(c, host, port, method, target, scratch_fields[..], body, scratch_out, true);
    } else {
        if !lease.enabled { ddtcp::release(lease, c); https::reset_retired(c); }
        state = https::start_pool(c, host, port, ddhost::snapshot.pool, method, target, scratch_fields[..], body, scratch_out,
                                  advertise, lease.enabled, ddhost::snapshot.generation, true);
    }
    if state != https::HANDSHAKE && state != https::READING && state != https::UPLOADING {
        ddtcp::release(lease, c);
        res.error.append("invalid or unsupported exchange");
        return false;
    }
    // DD owns a private result until dispatch returns. Keep the borrow
    // local to this exchange, including on persistent connections.
    assert(res.body.len == 0);
    var content = coding::Content { plain:res.body, .. };
    if !ddhost::drive(lease, content, c, scratch_out, req.timeout_ms, req.cancel_slot, res.error) { res.body.clear(); return false; }
    if c.state != https::COMPLETE {
        res.body.clear();
        if c.state == https::TLS_ERROR { res.error.append("TLS verification or handshake failed"); }
        else if c.state == https::TRUNCATED { res.error.append("incomplete response"); }
        else { res.error.append("invalid or unsupported exchange"); }
        return false;
    }
    res.status = c.response.status;
    res.headers.append(c.response.headers[..]);
    res.url.append(url);
    res.decoded = content.kind != 0;
    return true;
}
