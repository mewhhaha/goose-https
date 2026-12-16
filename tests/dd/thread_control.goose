import std;
import os;

fn main() {
    assert(hardware_threads() > 0);
    write_stdout("capacity\n");
}
