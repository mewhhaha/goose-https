# goose-https

An experimental, one-request HTTP/1.1 client over TLS 1.3. The Goose library
takes bytes in and produces bytes out. The host chooses the network policy,
resolves the name, connects, handles partial writes, and enforces deadlines.

This is a first integration for [DD's outbound client](https://github.com/mewhhaha/dd/blob/main/src/platform/http.goose)
and [wtime's WASI HTTPS work](https://github.com/mewhhaha/wtime/issues/15).
Neither consumer has been changed. The library and its dependencies still
need independent review and interoperability testing before deployment.

## Run the tests

Use a POSIX host with Git, Python 3, OpenSSL 3, Node 24, and the complete
[goosew v2026.6-5 release](https://github.com/mewhhaha/goose-to-wasm/releases/tag/v2026.6-5).
Put its `bin` directory on PATH and keep the sibling `host/web` directory.

```sh
python3 -B tests/test.py
```

The first run fetches five pinned source snapshots from GitHub. Later runs
reuse the local Git objects in `build/deps`. [scripts/prepare.py](scripts/prepare.py)
stages the modules as siblings under `build/` and adjusts only import paths in
the dependencies. Run it separately to stage an application beside them.
Edit `src/`, since staging regenerates the copies. The upstream bignum module
currently emits two deprecation warnings for `copy_into`.

[tests/protocol.goose](tests/protocol.goose) exercises validation, byte-at-a-time
parsing and limits. [tests/client.goose](tests/client.goose) drives the public
API compiled with `goosew --target wasm-direct -O2`. Node runs the Wasm32
module with goosew's bundled host and relays opaque bytes over a socket pair.
Python's TLS server checks SNI, ALPN and the exact binary POST. The test
generates ephemeral CA and leaf keys in a temporary directory. It covers
length and chunk framing, repeated fields, informational responses,
ambiguous framing, early EOF, cancellation before the first write, and TLS
rejection of a wrong name, unrelated CA and expired leaf. No external
HTTPS service is involved in the exchanges.

## Driving one exchange

1. Create a fresh `https::Client {}` and an empty `u8[>..]` output buffer.
   Call `https::start` once. Supply an ASCII DNS hostname, port, a nonempty
   concatenation of trusted DER certificates, method, escaped path with
   optional query, CRLF-terminated header lines without a blank line, and body.
2. Flush **all** output in order and clear the buffer. While
   `https::active(client)`, pass received ciphertext to `https::feed` and
   repeat. Use bounded reads, for example 16 KiB, since the TLS engine can
   buffer the decrypted batch. Flush terminal output too, including a TLS
   alert or close notification, if the transport is still usable.
3. On EOF or transport failure while active, call `https::stop(client, false)`.
   For cancellation or timeout, discard unsent output, call
   `https::stop(client, true)`, and close the connection. Preserve the host's
   own I/O error or deadline reason. The protocol cannot interrupt a blocked
   host call.
4. Only consume `client.response` for `https::COMPLETE`. The result includes
   `status`, final `headers` in wire order including repeated fields and their
   CRLFs, and `body` with chunk framing removed. There is no status line
   or final blank line in `headers`. HTTP errors like 404 are valid responses.
   Discard the connection and client after any terminal state.

```goose
import std;
import https;

// roots_der comes from the caller's trust configuration.
var client = https::Client {};
var out: u8[>..] = [];
https::start(client, "example.org", 443, roots_der, "GET", "/v1?a=1",
             "Accept: application/json\r\n", "", out);
// Send out, then call https::feed(client, received, out) for each read.
```

Treat client internals as read-only. The hostname supplies SNI, certificate
identity and Host. The library offers only HTTP/1.1 via ALPN and accepts an
absent selection. It queues the request until the TLS engine reports both
a complete handshake and a verified peer. Empty and malformed root inputs
fail without falling back to system trust. The host must provide secure
random bytes and an accurate wall clock through the Goose OS interfaces.

| State | Meaning |
| --- | --- |
| `HANDSHAKE`, `READING` | Flush pending records and continue |
| `COMPLETE` | One framed final response |
| `BAD_REQUEST`, `BAD_ROOTS` | Invalid local input |
| `TLS_ERROR` | TLS failed. Inspect `client.conn.alert` and `client.conn.error` for upstream diagnostics |
| `BAD_RESPONSE`, `TRUNCATED` | Invalid or unsupported framing, or an incomplete exchange |
| `CANCELLED` | Host stopped the exchange |

## Scope and remaining work

- [http1.goose](src/http1.goose) works independently of TLS and sockets.
  GET, HEAD and POST are supported. Only POST takes a body. The encoder
  owns Host, length, connection and encoding negotiation. It sends
  `Connection: close` and requests identity encoding. Content coding, if
  returned anyway, is preserved. Request and response bodies are buffered
  up to 8 MiB each. Limits also include an 8 KiB target, 8 KiB field lines,
  64 KiB of caller fields and 64 KiB of aggregate response metadata including
  chunk lines and interim responses.
- Body-bearing responses require one Content-Length or plain chunked framing.
  Close-delimited bodies, duplicate lengths, chunk extensions, nonempty
  trailers, protocol upgrades and HTTP/2 are unsupported. Redirects are
  returned to the caller. URL parsing, IP literals, proxies, streaming,
  decompression, connection reuse and automatic redirects remain open.
- [https.goose](src/https.goose) uses SorinS
  [goose-tls](https://github.com/SorinS/goose-tls/tree/v0.9.1),
  [bigmongoose](https://github.com/SorinS/bigmongoose/tree/v0.9.1),
  [x509goose](https://github.com/SorinS/x509goose/tree/v0.9.1),
  [asn1goose](https://github.com/SorinS/asn1goose/tree/v0.9.1) and
  [entropygoose](https://github.com/SorinS/entropygoose/tree/v0.9.1).
  Version 0.9.1 keeps crypto in Goose. The newer bigmongoose 0.9.5 uses native
  CPU helpers. The OpenSSL command and Python TLS implementation are fixture
  dependencies only.
- DD still needs a host adapter, URL and redirect policy, cancellation and
  deadline integration, decoding and comparison against libcurl. wtime
  needs resolver and trust-store integration, WASI Preview 2 and 3 adapters,
  and comparison against the Rust host. Neither consumer, native AOT,
  public PKI interoperability, concurrent loads nor a security audit are
  covered by the local fixture.
