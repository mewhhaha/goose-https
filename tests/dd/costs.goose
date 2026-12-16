// One process, one active transfer. Injected only with --costs.
// All intervals are wall time in ns. Never log identities or payloads.
namespace costs;
import std;
import os;
import binary;

var start: i64 = 0;
var hello: i64 = 0;
var connect: i64 = 0;
var wait: i64 = 0;
var io: i64 = 0;
var handshake: i64 = 0;
var response: i64 = 0;

fn report() {
    var frame: u8[>..] = [];
    for sample in [start, hello, connect, wait, io, handshake, response] {
        binary::write_u64le(frame, sample as u64);
    }
    write_stdout(frame[..]);
    start = 0;
    hello = 0;
    connect = 0;
    wait = 0;
    io = 0;
    handshake = 0;
    response = 0;
}
