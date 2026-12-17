// Staged into DD's client namespace for the opt-in worker comparison.
// The same parser supplies allowed_destination and the transfer endpoint.
// Only canonical HTTPS URLs with an explicit origin-form path are admitted.
fn endpoint(url: const u8[:]) -> const u8[:], i64, const u8[:] {
    if !ascii_starts_with_ci(url, "https://") { return "", 0, ""; }
    let slash = find_byte(url, '/', 8);
    if slash < 0 { return "", 0, ""; }
    let authority = url[8..slash];
    let colon = find_byte(authority, ':', 0);
    var port: i64 = 443;
    if colon >= 0 {
        let digits = authority[colon + 1..];
        if digits.len == 0 || digits[0] == '0' { return "", 0, ""; }
        port = http1::length(digits, 10, 65535);
    }
    let host = authority[..if colon < 0 { authority.len } else { colon }];
    let target = url[slash..];
    if port < 1 || !http1::valid_host(host) || !http1::valid_target(target) { return "", 0, ""; }
    return host, port, target;
}

fn authority(url: const u8[:], dst: u8[:]) -> i64 {
    let host, port, _target = endpoint(url);
    if port == 0 { return -1; }
    var out: u8[>..] = [];
    out.append(host);
    out.push(':');
    format_int(out, port);
    if out.len > dst.len { return -1; }
    copy_from(dst[..out.len], out[..]);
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
        if find_byte(line, ':', 0) < 0 && line[line.len - 1] == ';' {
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

fn dispatch(req: const Request&, method: const u8[:], url: const u8[:], body: const u8[:],
            res: Response&, c: https::Client&, lease: ddtcp::Lease&) -> bool {
    let ok = attempt(req, method, url, body, res, c, lease);
    if !ok {
        res.body.clear();
        ddtcp::release(lease, c);
    }
    return ok;
}

fn attempt(req: const Request&, method: const u8[:], url: const u8[:], body: const u8[:],
           res: Response&, c: https::Client&, lease: ddtcp::Lease&) -> bool {
    let host, port, target = endpoint(url);
    var fields: u8[>..] = [];
    if req.follow || !req.valid || port == 0 || !request_fields(req, fields) {
        res.error.append("unsupported HTTPS request");
        return false;
    }
    // The trusted host decides before TLS starts. Never switch after an
    // attempted transfer, including on certificate and content errors.
    var mode: u8[>..] = [];
    ddhost::mode(mode);
    if lease.enabled && mode[..] != "goose-installed" && mode[..] != "goose-managed" { res.error.append("invalid lease policy"); return false; }
    if mode[..] == "deny-trust" { res.error.append("unsupported trust policy"); return false; }
    if mode[..] == "curl" || mode[..] == "decode" || mode[..] == "system" {
        if !http1::valid_fields(fields[..]) || body.len > http1::MAX_BODY ||
           (method != "GET" && method != "POST" && method != "HEAD") ||
           (method != "POST" && body.len != 0) {
            res.error.append("unsupported HTTPS request");
            return false;
        }
        return legacy_send(req, method, url, body, res);
    }
    let advertise = mode[..] == "goose-coded";
    let bundle = mode[..] == "goose-managed" || mode[..] == "goose-bundle" || mode[..] == "goose-installed" ||
                   mode[..] == "goose-debian" || mode[..] == "goose-rhel";
    if mode[..] != "goose" && !advertise && !bundle { res.error.append("unknown transport"); return false; }
    if !ddhost::trust(mode[..], lease) { res.error.append("missing trust roots"); return false; }
    var out: u8[>..] = [];
    if lease.enabled && ddtcp::prepare(lease, c, host, port, target, ddhost::option(4, 65535),
                                       ddhost::snapshot.generation, ddhost::snapshot.reuse_until) {
        https::again(c, host, port, method, target, fields[..], body, out);
    } else {
        https::start_pool(c, host, port, ddhost::snapshot.pool, method, target, fields[..], body, out, advertise, lease.enabled);
    }
    // DD owns a private result until dispatch returns. Keep the borrow
    // local to this exchange, including on persistent connections.
    assert(res.body.len == 0);
    var content = coding::Content { plain:res.body, .. };
    if !ddhost::drive(lease, content, c, out, req.timeout_ms, req.cancel_slot, res.error) { return false; }
    if c.state != https::COMPLETE {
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
