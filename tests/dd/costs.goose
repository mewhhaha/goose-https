// One process, one active transfer. Filled from instrument.py for --costs.
namespace costs;
import std;
import os;
import binary;

var phase: i64 = 0;
// DECLARE

fn report() {
    var frame: u8[>..] = [];
    // WRITE
    write_stdout(frame[..]);
}
