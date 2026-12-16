// Public test vectors. No fixed seed is used by the live client.
import std;
import binary;
import x25519;
import gcm;
import handshake;

fn digit(ch: u8) -> u8 {
    if ch >= '0' && ch <= '9' { return ch - '0'; }
    assert(ch >= 'a' && ch <= 'f');
    return ch - 'a' + 10;
}

fn decode(hex: const u8[:]) -> u8[>..] {
    var data: u8[>..] = [];
    assert(hex.len % 2 == 0);
    for i in hex.len / 2 {
        data.push(digit(hex[2*i]) * 16 + digit(hex[2*i+1]));
    }
    return data;
}

fn vectors() {
    // RFC 7748 section 6.1.
    let alice = decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let bob_pub = decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let alice_pub = bignum::x25519_base(alice);
    assert(alice_pub[..] == decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")[..]);
    let secret, accepted = bignum::x25519_shared(alice, bob_pub);
    assert(accepted && secret[..] == decode("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")[..]);
    let zero: u8[32] = [0; 32];
    let invalid, ok = bignum::x25519_shared(alice, zero);
    assert(!ok && invalid[..] == zero[..]);

    // AES-256-GCM, 96-bit IV, one all-zero block and no AAD.
    let g = bignum::gcm_init(zero);
    var payload: u8[16] = [0; 16];
    var tag = bignum::gcm_encrypt(g, zero[..12], "", payload);
    assert(payload[..] == decode("cea7403d4d606b6e074ec5d3baf39d18")[..]);
    assert(tag[..] == decode("d0d1c8a799996bf0265b98b5d48ab919")[..]);
    var other = payload;
    assert(bignum::gcm_decrypt(g, zero[..12], "", payload, tag));
    assert(payload[..] == zero[..16]);
    tag[15] ^= 1;
    assert(!bignum::gcm_decrypt(g, zero[..12], "", other, tag));
    assert(other[..] == zero[..16]);
}

// Inspect the serialized list without using the library's hybrid splitter.
fn shares(group: u16, fallback: u16, kem: i64, point: i64, kem_first: bool) {
    var cfg = tls::client_config("fixture.test", "");
    var c = tls::new_conn(false, 42);
    c.offer13 = true;
    let first = tls::client_shares(c, cfg, group);
    let next = 6 + kem + point;
    assert(first.len == next + 4 + point && c.group == group && c.group2 == fallback);
    assert(binary::u16be(first, 0) == first.len - 2);
    assert(binary::u16be(first, 2) == group && binary::u16be(first, 4) == kem + point);
    assert(binary::u16be(first, next) == fallback && binary::u16be(first, next+2) == point);
    let offset = if kem_first { 6 + kem } else { 6 };
    let reference = tls::ecdh_public(c, fallback);
    assert(first[offset..offset+point] == reference[..]);
    assert(first[next+4..] == reference[..]);

    // A cookie-only retry regenerates the public values from the keys.
    c.hrr = true;
    let repeat = tls::client_shares(c, cfg, 0);
    assert(repeat[..] == first[..]);
    // A retry requesting a new group must send a single share.
    let retry = tls::client_shares(c, cfg, group);
    assert(retry.len == next && c.group2 == 0);
    assert(retry[6..] != first[6..next]);
    c.hrr = false;
    cfg.groups.clear();
    cfg.groups.push(group);
    let only = tls::client_shares(c, cfg, group);
    assert(only.len == next && c.group2 == 0);
    tls::wipe(c);
}

fn fresh() -> u8[>..] {
    var c = tls::new_conn(false, 0);
    c.offer13 = true;
    let cfg = tls::client_config("fixture.test", "");
    let data = tls::client_shares(c, cfg, tls::GROUP_X25519MLKEM768);
    tls::wipe(c);
    return data;
}

fn main() {
    vectors();
    shares(tls::GROUP_X25519MLKEM768, tls::GROUP_X25519, 1184, 32, true);
    shares(tls::GROUP_SECP256R1MLKEM768, tls::GROUP_SECP256R1, 1184, 65, false);
    shares(tls::GROUP_SECP384R1MLKEM1024, tls::GROUP_SECP384R1, 1568, 97, false);
    let a = fresh();
    let b = fresh();
    assert(a[6..1190] != b[6..1190] && a[1190..1222] != b[1190..1222]);
    print("ok X25519, AES-256-GCM, three hybrid key shares, fallback and fresh entropy");
}
