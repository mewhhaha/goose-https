// Public vector inputs. Never used by TLS connections or production keys.
import std;
import os;
import gcm;

fn main() {
    var key: u8[32] = [0; 32];
    var nonce: u8[12] = [0; 12];
    for i in key.len { key[i] = i as u8; }
    for i in nonce.len { nonce[i] = (i + 32) as u8; }
    let g = bignum::gcm_init(key);
    // Full TLS payload plus inner content type. Exercise bulk and tail.
    var data: u8[16385] = [0; 16385];
    for i in 16384 { data[i] = (i % 256) as u8; }
    data[16384] = 23;
    let original = data;
    let aad = "\x17\x03\x03\x40\x11";
    var tag = bignum::gcm_encrypt(g, nonce, aad, data);
    var corrupt = data;
    var wrong = data;
    write_stdout(data[..]);
    write_stdout(tag[..]);
    assert(bignum::gcm_decrypt(g, nonce, aad, data, tag));
    assert(data[..] == original[..]);
    corrupt[8192] ^= 1;
    assert(!bignum::gcm_decrypt(g, nonce, aad, corrupt, tag));
    tag[15] ^= 1;
    assert(!bignum::gcm_decrypt(g, nonce, aad, wrong, tag));
    for i in data.len { assert(corrupt[i] == 0 && wrong[i] == 0); }
    flush_stdout();
}
