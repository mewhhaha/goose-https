// Explicit host grants only. Network selection, connection ownership and
// deadlines stay with the host. This bridge does not dispatch guest calls.
namespace whttps;
import std;
import component.linker;
import wasi.context;
import wasi.http_client;
import wasi.http_dispatch;
import wasi.http_wire;
import wasi.http_fields;
import http1;
import https;

fn start(ctx: wwasi::Preview2&, req: wwasi::HttpRequest, roots: const u8[:],
         client: https::Client&, out: u8[>..]&) -> i64 {
    if !wwasi::http_eq(req.scheme, "https") { return 19; }
    var port: i64 = 443;
    var host = req.authority;
    for i in req.authority.len {
        if req.authority[i] == ':' {
            host = req.authority[..i];
            port = wwasi::http_number(req.authority[i + 1..], 10);
            break;
        }
    }
    if !http1::valid_host(host) || port < 1 || port > 65535 ||
       !http1::valid_target(req.path_with_query) { return 19; }
    if !wwasi::http_granted(ctx, host, port) { return 15; }
    if req.body.len > min(http1::MAX_BODY, ctx.max_http_body_bytes) { return 17; }
    if req.method != "HEAD" && req.method != "POST" && req.method != "GET" { return 18; }
    var packed: u8[>..] = [];
    var count: i64 = 0;
    for field in req.headers {
        let rc = wwasi::add_header(ctx, packed, count, field.name, field.value);
        if rc >= 0 { return if rc == 0 { 22 } else { 21 }; }
    }
    var fields: u8[>..] = [];
    wwasi::each_header(packed[..]) { name, value =>
        fields.append(name);
        fields.append(": ");
        fields.append(value);
        fields.append("\r\n");
    };
    var name: u8[..253] = [];
    name.append(host);
    var method: u8[..4] = [];
    method.append(req.method);
    let state = https::start(client, name[..], port, roots, method[..], req.path_with_query,
                             fields[..], req.body, out);
    if state == https::BAD_ROOTS { return 37; }
    if state != https::HANDSHAKE { return 35; }
    return -1;
}

// Convert verified final fields through wtime's parser to retain repeated
// names, lowercase normalization and host quotas. Never publish partial data.
fn collect(ctx: wwasi::Preview2&, client: const https::Client&, res: wwasi::HttpResponse&) -> i64 {
    if client.state == https::TLS_ERROR { return if client.conn.error != 0 { 13 } else { 12 }; }
    if client.state == https::TRUNCATED { return 25; }
    if client.state != https::COMPLETE || client.streaming { return 35; }
    if client.response.body.len > ctx.max_http_body_bytes { return 28; }
    var message = wwasi::HttpMessage {};
    let lines = client.response.headers[..];
    var start: i64 = 0;
    for i in lines.len {
        if lines[i] != '\n' { continue; }
        let rc = wwasi::http_parse_field(ctx, message, message.headers, lines[start..i - 1], false);
        if rc >= 0 {
            wwasi::recycle_message(ctx, message);
            return rc;
        }
        start = i + 1;
    }
    res.status = client.response.status as u64;
    res.headers.clear();
    res.headers.append(wwasi::http_bytes(ctx, message.headers));
    res.body.clear();
    res.body.append(client.response.body[..]);
    res.trailers.clear();
    wwasi::recycle_message(ctx, message);
    return -1;
}
