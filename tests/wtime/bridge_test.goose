import std;
import os;
import component.linker;
import wasi.context;
import wasi.http_client;
import wasi.http_dispatch;
import fixture;
import https;
import bridge;

fn main() {
    var roots: u8[4096] = [0; 4096];
    let nr = options(0, roots);
    var mode: u8[>..] = [];
    arg(2, mode);
    var ctx = wwasi::Preview2 { .. };
    ctx.preview3 = mode[..] == "p3";
    let fields = [wwasi::HttpField { name: "X-Test", value: "goose" }];
    let req = wwasi::HttpRequest { method: "POST", scheme: "https", authority: "fixture.test:8443",
        path_with_query: "/check?q=1", headers: fields, body: "a\x00b" };
    var c = https::Client {};
    var out: u8[>..] = [];
    assert(whttps::start(ctx, req, roots[..nr], c, out) == 15 && out.len == 0);
    assert(wwasi::allow_http_host(ctx, "fixture.test", 443));
    assert(whttps::start(ctx, req, roots[..nr], c, out) == 15 && out.len == 0);
    assert(wwasi::allow_http_host(ctx, "FIXTURE.TEST", 8443));
    assert(whttps::start(ctx, req, roots[..nr], c, out) == -1);
    var buf: u8[18437] = [0; 18437];
    while https::active(c) {
        if out.len > 0 { transmit(out[..]); out.clear(); }
        let n = receive(buf);
        if n <= 0 { https::stop(c, false); break; }
        https::feed(c, buf[..n], out);
    }
    if out.len > 0 { transmit(out[..]); }
    var res = wwasi::HttpResponse {};
    let rc = whttps::collect(ctx, c, res);
    if mode[..] == "bad" {
        assert(rc == 13 && res.status == 0 && res.body.len == 0);
        report("rejected\n");
        return;
    }
    assert(rc == -1 && res.status == 200);
    assert(res.headers[..] == "set-cookie\x00a\x00set-cookie\x00b\x00content-length\x003\x00");
    assert(res.body[..] == "x\x00y");
    ctx.max_http_body_bytes = 2;
    assert(whttps::collect(ctx, c, res) == 28);
    ctx.max_http_body_bytes = 3;
    ctx.max_http_headers = 2;
    assert(whttps::collect(ctx, c, res) == 26);
    ctx.max_http_headers = 3;
    assert(whttps::collect(ctx, c, res) == -1);
    report("collected\n");
}
