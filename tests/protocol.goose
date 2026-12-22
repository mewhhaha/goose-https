import std;
import http1;
import https;

fn requests() {
    var wire: u8[>..] = [];
    assert(http1::encode("GET", "example.org", 443, "/q?a=%23", "X-Empty:\r\n", "", wire));
    assert(wire[..] == "GET /q?a=%23 HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\nAccept-Encoding: identity\r\nX-Empty:\r\n\r\n");
    wire.clear();
    assert(!http1::encode("GET", "bad@name", 443, "/", "", "", wire));
    assert(!http1::encode("GET", "a..b", 443, "/", "", "", wire));
    assert(!http1::encode("GET", "x", 65536, "/", "", "", wire));
    assert(!http1::encode("GET", "127.0.0.1", 443, "/", "", "", wire));
    assert(!http1::encode("HEAD", "x", 443, "/", "", "body", wire));
    assert(!http1::encode("CONNECT", "x", 443, "/", "", "", wire));
    assert(!http1::encode("GET", "x", 443, "/ HTTP/1.1\r\nX:a", "", "", wire));
    assert(!http1::encode("GET", "x", 443, "/x%0", "", "", wire));
    assert(!http1::encode("GET", "x", 443, "/#frag", "", "", wire));
    assert(!http1::encode("GET", "x", 443, "/", "hOsT: y\r\n", "", wire));
    assert(!http1::encode("POST", "x", 443, "/", "Content-Length: 1\r\n", "", wire));
    assert(!http1::encode("POST", "x", 443, "/", "TRANSFER-Encoding: chunked\r\n", "", wire));
    assert(!http1::encode("GET", "x", 443, "/", "Keep-Alive: timeout=5\r\n", "", wire));
    assert(!http1::encode("GET", "x", 443, "/", "X: a\nY: b\r\n", "", wire));
    assert(!http1::encode("GET", "x", 443, "/", "X: a\r\n\r\n", "", wire));
    assert(!http1::encode("GET", "x", 443, "/", "X: a\x00b\r\n", "", wire));
    assert(wire.len == 0);
}

fn fragmented(data: const u8[:], code: i64, headers: const u8[:], body: const u8[:], head: bool) {
    var d = http1::Decoder { head: head };
    for i in data.len {
        let phase = http1::feed(d, data[i..i + 1]);
        assert(phase != http1::FAILED);
        assert((phase == http1::DONE) == (i + 1 == data.len));
    }
    assert(d.status == code && d.headers[..] == headers && d.body[..] == body);
}

fn invalid(data: const u8[:]) {
    var d = http1::Decoder {};
    assert(http1::feed(d, data) == http1::FAILED);
    assert(http1::feed(d, "") == http1::FAILED);
}

fn responses() {
    fragmented("HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 404 Missing\r\nContent-Length: 3\r\n\r\nerr",
               404, "Content-Length: 3\r\n", "err", false);
    fragmented("HTTP/1.1 200 OK\r\nTransfer-Encoding: ChUnKeD\r\n\r\n1\r\nx\r\nA\r\n0123456789\r\n0\r\n\r\n",
               200, "Transfer-Encoding: ChUnKeD\r\n", "x0123456789", false);
    fragmented("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n", 200, "Content-Length: 100\r\n", "", true);
    fragmented("HTTP/1.1 204 No Content\r\n\r\n", 204, "", "", false);
    fragmented("HTTP/1.1 304 Not Modified\r\n\r\n", 304, "", "", false);
    invalid("HTTP/1.1 101 Switching Protocols\r\n\r\n");
    invalid("HTTP/1.1 200 OK\n\n");
    invalid("HTTP/1.1 200 OK\r\n\r\n");
    invalid("HTTP/1.1 200 OK\r\n folded: x\r\n\r\n");
    invalid("HTTP/1.1 200 OK\r\nContent-Length: 0\r\ncontent-length: 0\r\n\r\n");
    invalid("HTTP/1.1 200 OK\r\nContent-Length: 8388609\r\n\r\n");
    invalid("HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999999999\r\n\r\n");
    invalid("HTTP/1.1 200 OK\r\nContent-Length: +1\r\n\r\n");
    invalid("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nab");
    invalid("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n");
    invalid("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n");
    invalid("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n");
    invalid("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n800001\r\n");
    invalid("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n!x\r\n");
    invalid("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX: y\r\n\r\n");
    var line: u8[>..] = [];
    line.resize(http1::MAX_LINE + 1, 'a');
    invalid(line[..]);
    var many: u8[>..] = [];
    many.append("HTTP/1.1 200 OK\r\n");
    for i in 16384 { many.append("X:\r\n"); }
    invalid(many[..]);
}

fn bad_start(host: const u8[:], roots: const u8[:], expected: i64) {
    var client = https::Client {};
    var out: u8[>..] = [];
    assert(https::start(client, host, 443, roots, "GET", "/", "", "", out) == expected);
    assert(https::feed(client, "abc", out) == expected);
    assert(out.len == 0);
}

fn bounds() {
    var wire: u8[>..] = [];
    var payload: u8[>..] = [];
    payload.resize(http1::MAX_BODY + 1, 'a');
    assert(!http1::encode("POST", "x", 443, "/", "", payload[..], wire));
    assert(wire.len == 0);
    assert(http1::encode("POST", "x", 443, "/", "", payload[..http1::MAX_BODY], wire));
    var d = http1::Decoder {};
    assert(http1::feed(d, "HTTP/1.1 200 OK\r\nContent-Length: 8388608\r\n\r\n") == http1::FIXED);
    assert(http1::feed(d, payload[..http1::MAX_BODY]) == http1::DONE);
    assert(d.body.len == http1::MAX_BODY);
    var target: u8[>..] = [];
    target.resize(http1::MAX_LINE, '/');
    assert(http1::valid_target(target[..]));
    target.push('/');
    assert(!http1::valid_target(target[..]));
    var fields: u8[>..] = [];
    for i in 8 {
        fields.append("X:");
        fields.append(payload[..8188]);
        fields.append("\r\n");
    }
    assert(fields.len == http1::MAX_META && http1::valid_fields(fields[..]));
    fields.append("Y:\r\n");
    assert(!http1::valid_fields(fields[..]));
    assert(!http1::encode_head("POST", "x", 443, "/", "", -1, wire));
    assert(!http1::encode_head("POST", "x", 443, "/", "", http1::MAX_STREAM + 1, wire));
    assert(http1::encode_head("POST", "x", 443, "/", "", http1::MAX_STREAM, wire));
}

fn cleartext() {
    let v6, port = http1::authority_parts("[::1]:8080",true,true);
    assert(v6 == "[::1]" && port == 8080);
    let name, standard = http1::authority_parts("example.org",true,false);
    assert(name == "example.org" && standard == 80);
    let _v4, denied = http1::authority_parts("127.0.0.1:443",false,true);
    assert(denied == 0);
    let _host, invalid_port = http1::authority_parts("example.org:080",true,true);
    assert(invalid_port == 0);
    var wire: u8[>..] = [];
    assert(!http1::encode("GET","[::1]",443,"/","","",wire));
    assert(!http1::encode("GET","127.00.0.1",80,"/","","",wire,false,false,true));
    assert(!http1::encode("GET","[::1]:80",80,"/","","",wire,false,false,true));
    assert(!http1::encode("GET","[::1]",80,"/","Host: x\r\n","",wire,false,false,true));
    assert(http1::encode("GET","[::1]",443,"/","","",wire,false,false,true));
    assert(wire[..] == "GET / HTTP/1.1\r\nHost: [::1]:443\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n");
    wire.clear();
    assert(http1::encode("GET","127.0.0.1",80,"/","","",wire,false,false,true));
    assert(wire[..] == "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n");
    invalid("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n");
    invalid("HTTP/1.1 200 OK\r\n\r\n");
    var d = http1::Decoder { cleartext:true, limit:3, .. };
    assert(http1::feed(d,"HTTP/1.0 200 OK\r\n\r\nab") == http1::UNTIL_EOF);
    assert(http1::feed(d,"c") == http1::UNTIL_EOF && d.body[..] == "abc");
    assert(http1::eof(d) == http1::DONE);
    d = http1::Decoder { cleartext:true, limit:1, .. };
    assert(http1::feed(d,"HTTP/1.1 200 OK\r\n\r\nab") == http1::FAILED);
    d = http1::Decoder { cleartext:true, .. };
    assert(http1::feed(d,"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\na") == http1::FIXED);
    assert(http1::eof(d) == http1::FAILED);
    d = http1::Decoder { cleartext:true, .. };
    assert(http1::feed(d,"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n") == http1::SIZE);
    assert(http1::eof(d) == http1::FAILED);
}

fn direct_sink() {
    var d = http1::Decoder {};
    var wire: u8[>..] = [];
    var sink: u8[>..] = [];
    assert(http1::feed_into(d, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", wire, false, sink, true) == http1::DONE);
    assert(!d.encoded && d.body.len == 0 && sink[..] == "hello" && d.received == 5);

    http1::reset(d);
    sink.clear();
    assert(http1::feed_into(d, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n3\r\n!!!\r\n0\r\n\r\n",
                            wire, false, sink, true) == http1::DONE);
    assert(!d.encoded && d.body.len == 0 && sink[..] == "hi!!!" && d.received == 5);

    // A 1xx interim header block must not taint d.encoded for the final response.
    http1::reset(d);
    sink.clear();
    assert(http1::feed_into(d, "HTTP/1.1 103 Early Hints\r\nContent-Encoding: gzip\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                            wire, false, sink, true) == http1::DONE);
    assert(!d.encoded && d.body.len == 0 && sink[..] == "ok");

    // Any Content-Encoding (including explicit identity) stays in d.body for content.goose.
    http1::reset(d);
    sink.clear();
    assert(http1::feed_into(d, "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\nwire",
                            wire, false, sink, true) == http1::DONE);
    assert(d.encoded && sink.len == 0 && d.body[..] == "wire");

    http1::reset(d);
    sink.clear();
    assert(http1::feed_into(d, "HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Length: 3\r\n\r\nraw",
                            wire, false, sink, true) == http1::DONE);
    assert(d.encoded && sink.len == 0 && d.body[..] == "raw");

    // http1::reset clears d.encoded for reuse on a subsequent identity response.
    http1::reset(d);
    sink.clear();
    assert(http1::feed_into(d, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nnew",
                            wire, false, sink, true) == http1::DONE);
    assert(!d.encoded && d.body.len == 0 && sink[..] == "new");

    // Direct UNTIL_EOF and trailing-bytes rejection.
    d = http1::Decoder { cleartext: true, limit: 4, .. };
    sink.clear();
    assert(http1::feed_into(d, "HTTP/1.0 200 OK\r\n\r\nabcd", wire, false, sink, true) == http1::UNTIL_EOF);
    assert(http1::eof(d) == http1::DONE && d.body.len == 0 && sink[..] == "abcd");
    http1::reset(d);
    sink.clear();
    assert(http1::feed_into(d, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nab", wire, false, sink, true) == http1::FAILED);
}

fn main() {
    cleartext();
    direct_sink();
    bounds();
    requests();
    responses();
    bad_start("", "bad", https::BAD_REQUEST);
    bad_start("fixture.test", "", https::BAD_ROOTS);
    bad_start("fixture.test", "bad", https::BAD_ROOTS);
    print("ok HTTP/1.1 framing, request validation and trust inputs");
}
