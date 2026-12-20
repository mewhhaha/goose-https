// Public-only NIST P-256 (secp256r1) ECDSA verification.
// Strictly isolated to public certificate and TLS CertificateVerify inputs.
// Never call from private-key signing, key generation, or ECDH.
//
// Field elements use 4x64-bit limbs in Montgomery form (w[0..4]).
// Portable fallback uses 8x32-bit zero-multiply P-256 CIOS Montgomery arithmetic;
// trusted x64 DD builds optionally accelerate fe_mul via 4x64-bit x86-64 mul/adc.
namespace p256verify;
import std;

struct Fe {
    w: u64[4] = [0; 4],
}

struct Jac {
    x: Fe = Fe {},
    y: Fe = Fe {},
    z: Fe = Fe {},
}

struct Work {
    t0: Fe = Fe {}, t1: Fe = Fe {}, t2: Fe = Fe {}, t3: Fe = Fe {},
    t4: Fe = Fe {}, t5: Fe = Fe {}, t6: Fe = Fe {}, t7: Fe = Fe {},
    t8: Fe = Fe {}, t9: Fe = Fe {}, t10: Fe = Fe {}, t11: Fe = Fe {},
    x3: Fe = Fe {}, y3: Fe = Fe {}, z3: Fe = Fe {},
}

var force_portable: bool = false;

const M32: u64 = 0xffffffff;

// P-256 prime p = 2^256 - 2^224 + 2^192 + 2^96 - 1 in 4x64-bit limbs
const PW0: u64 = 0xffffffffffffffff;
const PW1: u64 = 0x00000000ffffffff;
const PW2: u64 = 0x0000000000000000;
const PW3: u64 = 0xffffffff00000001;

// P-256 order n in 8x32-bit limbs
const N0: u64 = 0xfc632551;
const N1: u64 = 0xf3b9cac2;
const N2: u64 = 0xa7179e84;
const N3: u64 = 0xbce6faad;
const N4: u64 = 0xffffffff;
const N5: u64 = 0xffffffff;
const N6: u64 = 0x00000000;
const N7: u64 = 0xffffffff;
const N0I: u64 = 0xee00bc4f;

// R = 2^256 mod p (Montgomery 1)
const FE_ONE: Fe = Fe { w: [0x0000000000000001, 0xffffffff00000000, 0xffffffffffffffff, 0x00000000fffffffe] };
// R^2 mod p
const FE_R2: Fe = Fe { w: [0x0000000000000003, 0xfffffffbffffffff, 0xfffffffffffffffe, 0x00000004fffffffd] };
// Curve constant b in Montgomery form
const FE_B: Fe = Fe { w: [0xd89cdf6229c4bddf, 0xacf005cd78843090, 0xe5a220abf7212ed6, 0xdc30061d04874834] };

// Precomputed affine Montgomery coordinates for (2*i + 1) * G, i = 0..15 (4x64 limbs each).
const GX_TBL: u64[64] = [
    0x79e730d418a9143c, 0x75ba95fc5fedb601, 0x79fb732b77622510, 0x18905f76a53755c6,
    0xffac3f904eebc127, 0xb027f84a087d81fb, 0x66ad77dd87cbbc98, 0x26936a3fb6ff747e,
    0xbe1b8aaec45c61f5, 0x90ec649a94b9537d, 0x941cb5aad076c20c, 0xc9079605890523c8,
    0x0746354ea0173b4f, 0x2bd20213d23c00f7, 0xf43eaab50c23bb08, 0x13ba5119c3123e03,
    0x75c96e8f264e20e8, 0xabe6bfed59a7a841, 0x2cc09c0444c8eb00, 0xe05b3080f0c4e16b,
    0xea7d260a6245e404, 0x9de407956e7fdfe0, 0x1ff3a4158dac1ab5, 0x3e7090f1649c9073,
    0xccc425634b2ed709, 0x0e356769856fd30d, 0xbcbcd43f559e9811, 0x738477ac5395b759,
    0x72bcd8b7bc60055b, 0x03cc23ee56e27e4b, 0xee337424e4819370, 0xe2aa0e430ad3da09,
    0x97091dcbd53c5c9d, 0xf17624b6ac0a177b, 0xb0f139752cfe2dff, 0xc1a35c0a6c7a574e,
    0xfea912baa5659ae8, 0x68363aba25e1a16e, 0xb8842277752c41ac, 0xfe545c282897c3fc,
    0x562e4cecc135b208, 0x74e1b2654783f47d, 0x6d2a506c5a3f3b30, 0xecead9f4c16762fc,
    0xf4f876532de45068, 0x37c7a7e89e2e1f6e, 0xd0825fa2a3584069, 0xaf2cea7c1727bf42,
    0xa4a319acd837879f, 0x6fc1b49eed6b67b0, 0xe395993332f1f3af, 0x966742eb65432a2e,
    0x042c2af497e2feb4, 0xd36a42d7aebf7313, 0x49d2c9eb084ffdd7, 0x9f8aa54b2ef7c76a,
    0x5e5db46acb66e132, 0xf1be963a0d925880, 0x944a70270317b9e2, 0xe266f95948603d48,
    0xe2f73c696755ff89, 0xdd3cf7e7473017e6, 0x8ef5689d3cf7600d, 0x948dc4f8b1fc87b4,
];

const GY_TBL: u64[64] = [
    0xddf25357ce95560a, 0x8b4ab8e4ba19e45c, 0xd2e88688dd21f325, 0x8571ff1825885d85,
    0xb04c5c1fc983a7eb, 0x583e47ad0861fe1a, 0x788208311a2ee98e, 0xd5f06a29e587cc07,
    0xeb309b4ae7ba4f10, 0x73c568efe5eb882b, 0x3540a9877e7a1f68, 0x73a076bb2dd1e916,
    0x2847d0303f5b9d4d, 0x6742f2f25da67bdd, 0xef933bdc77c94195, 0xeaedd9156e240867,
    0x1eb7777aa45f3314, 0x56af7bedce5d45e3, 0x2b6e019a88b12f1a, 0x086659cdfd835f9b,
    0x1a7685612b944e88, 0x250f939ee57f61c8, 0x0c0daa891ead643d, 0x68930023e125b88e,
    0x35752b90c00ee17f, 0x68748390742ed2e3, 0x7cd06422bd1f5bc1, 0xfbc08769c9e7b797,
    0x40b8524f6383c45d, 0xd766355442a41b25, 0x64efa6de778a4797, 0x2042170a7079adf4,
    0x227d314693e79987, 0x0575bf30e89cb80e, 0x2f4e247f0d1883bb, 0xebd512263274c3d0,
    0x2d36e9e7dc4c696b, 0x5806244afba977c5, 0x85665e9be39508c1, 0xf720ee256d12597b,
    0xf29dd4b2e286e5b9, 0x1b0fadc083bb3c61, 0x7a75023e7fac29a4, 0xc086d5f1c9477fa3,
    0x0360a4fb9e4785a9, 0xe5fda49c27299f4a, 0x48068e1371ac2f71, 0x83d0687b9077666f,
    0x4b8dc9feb4966228, 0x96cc631243f43950, 0x12068859c9b731ee, 0x7b948dc356f79968,
    0x9200b7ba09895e70, 0x3bd0c66fddb7fb58, 0x2d97d10878eb4cbb, 0x2d431068d84bde31,
    0x98db66735c208899, 0x90472447a2fb18a3, 0x8a966939777c619f, 0x3798142a2a3be21b,
    0xd9e9fe814ea53299, 0x2d921ca298eb6028, 0xfaecedfd0c9803fc, 0xf38ae8914d7b4745,
];

inline fn fe_is_zero(a: const Fe&) -> bool {
    return (a.w[0] | a.w[1] | a.w[2] | a.w[3]) == 0;
}

inline fn fe_eq(a: const Fe&, b: const Fe&) -> bool {
    return ((a.w[0] ^ b.w[0]) | (a.w[1] ^ b.w[1]) | (a.w[2] ^ b.w[2]) | (a.w[3] ^ b.w[3])) == 0;
}

inline fn fe_lt_p(a: const Fe&) -> bool {
    if a.w[3] != PW3 { return a.w[3] < PW3; }
    if a.w[2] != 0 { return false; }
    if a.w[1] != PW1 { return a.w[1] < PW1; }
    return a.w[0] < PW0;
}

fn be64(b: const u8[:], off: i64) -> u64 {
    return ((b[off] as u64) << 56) | ((b[off + 1] as u64) << 48) |
           ((b[off + 2] as u64) << 40) | ((b[off + 3] as u64) << 32) |
           ((b[off + 4] as u64) << 24) | ((b[off + 5] as u64) << 16) |
           ((b[off + 6] as u64) << 8) | (b[off + 7] as u64);
}

fn fe_from_be(b: const u8[:], out: Fe&) {
    out.w[3] = be64(b, 0);
    out.w[2] = be64(b, 8);
    out.w[1] = be64(b, 16);
    out.w[0] = be64(b, 24);
}

inline fn fe_reduce_once(out: Fe&, carry: u64) {
    let a0 = out.w[0]; let a1 = out.w[1]; let a2 = out.w[2]; let a3 = out.w[3];
    let d0 = a0 - PW0; let b0: u64 = if a0 < PW0 { 1 } else { 0 };
    let t1 = a1 - PW1; let b1a: u64 = if a1 < PW1 { 1 } else { 0 };
    let d1 = t1 - b0;  let b1: u64 = b1a | (if t1 < b0 { 1 } else { 0 });
    let d2 = a2 - b1;  let b2: u64 = if a2 < b1 { 1 } else { 0 };
    let t3 = a3 - PW3; let b3a: u64 = if a3 < PW3 { 1 } else { 0 };
    let d3 = t3 - b2;  let b3: u64 = b3a | (if t3 < b2 { 1 } else { 0 });
    if carry != 0 || b3 == 0 {
        out.w[0] = d0; out.w[1] = d1; out.w[2] = d2; out.w[3] = d3;
    }
}

fn fe_add(a: const Fe&, b: const Fe&, out: Fe&) {
    let s0 = a.w[0] + b.w[0]; let c0: u64 = if s0 < a.w[0] { 1 } else { 0 };
    let t1 = a.w[1] + b.w[1]; let c1a: u64 = if t1 < a.w[1] { 1 } else { 0 };
    let s1 = t1 + c0;         let c1: u64 = c1a | (if s1 < t1 { 1 } else { 0 });
    let t2 = a.w[2] + b.w[2]; let c2a: u64 = if t2 < a.w[2] { 1 } else { 0 };
    let s2 = t2 + c1;         let c2: u64 = c2a | (if s2 < t2 { 1 } else { 0 });
    let t3 = a.w[3] + b.w[3]; let c3a: u64 = if t3 < a.w[3] { 1 } else { 0 };
    let s3 = t3 + c2;         let c3: u64 = c3a | (if s3 < t3 { 1 } else { 0 });
    out.w[0] = s0; out.w[1] = s1; out.w[2] = s2; out.w[3] = s3;
    fe_reduce_once(out, c3);
}

fn fe_add_in(a: Fe&, b: const Fe&) {
    let s0 = a.w[0] + b.w[0]; let c0: u64 = if s0 < a.w[0] { 1 } else { 0 };
    let t1 = a.w[1] + b.w[1]; let c1a: u64 = if t1 < a.w[1] { 1 } else { 0 };
    let s1 = t1 + c0;         let c1: u64 = c1a | (if s1 < t1 { 1 } else { 0 });
    let t2 = a.w[2] + b.w[2]; let c2a: u64 = if t2 < a.w[2] { 1 } else { 0 };
    let s2 = t2 + c1;         let c2: u64 = c2a | (if s2 < t2 { 1 } else { 0 });
    let t3 = a.w[3] + b.w[3]; let c3a: u64 = if t3 < a.w[3] { 1 } else { 0 };
    let s3 = t3 + c2;         let c3: u64 = c3a | (if s3 < t3 { 1 } else { 0 });
    a.w[0] = s0; a.w[1] = s1; a.w[2] = s2; a.w[3] = s3;
    fe_reduce_once(a, c3);
}

fn fe_dbl(a: const Fe&, out: Fe&) {
    let a0 = a.w[0]; let a1 = a.w[1]; let a2 = a.w[2]; let a3 = a.w[3];
    out.w[0] = a0 << 1;
    out.w[1] = (a1 << 1) | (a0 >> 63);
    out.w[2] = (a2 << 1) | (a1 >> 63);
    out.w[3] = (a3 << 1) | (a2 >> 63);
    fe_reduce_once(out, a3 >> 63);
}

fn fe_dbl_in(a: Fe&) {
    let a0 = a.w[0]; let a1 = a.w[1]; let a2 = a.w[2]; let a3 = a.w[3];
    a.w[0] = a0 << 1;
    a.w[1] = (a1 << 1) | (a0 >> 63);
    a.w[2] = (a2 << 1) | (a1 >> 63);
    a.w[3] = (a3 << 1) | (a2 >> 63);
    fe_reduce_once(a, a3 >> 63);
}

inline fn fe_add_p(out: Fe&) {
    let a0 = out.w[0]; let a1 = out.w[1]; let a2 = out.w[2]; let a3 = out.w[3];
    let s0 = a0 + PW0; let c0: u64 = if s0 < a0 { 1 } else { 0 };
    let t1 = a1 + PW1; let c1a: u64 = if t1 < a1 { 1 } else { 0 };
    let s1 = t1 + c0;  let c1: u64 = c1a | (if s1 < t1 { 1 } else { 0 });
    let s2 = a2 + c1;  let c2: u64 = if s2 < a2 { 1 } else { 0 };
    let s3 = a3 + PW3 + c2;
    out.w[0] = s0; out.w[1] = s1; out.w[2] = s2; out.w[3] = s3;
}

fn fe_sub(a: const Fe&, b: const Fe&, out: Fe&) {
    let d0 = a.w[0] - b.w[0]; let k0: u64 = if a.w[0] < b.w[0] { 1 } else { 0 };
    let t1 = a.w[1] - b.w[1]; let k1a: u64 = if a.w[1] < b.w[1] { 1 } else { 0 };
    let d1 = t1 - k0;         let k1: u64 = k1a | (if t1 < k0 { 1 } else { 0 });
    let t2 = a.w[2] - b.w[2]; let k2a: u64 = if a.w[2] < b.w[2] { 1 } else { 0 };
    let d2 = t2 - k1;         let k2: u64 = k2a | (if t2 < k1 { 1 } else { 0 });
    let t3 = a.w[3] - b.w[3]; let k3a: u64 = if a.w[3] < b.w[3] { 1 } else { 0 };
    let d3 = t3 - k2;         let k3: u64 = k3a | (if t3 < k2 { 1 } else { 0 });
    out.w[0] = d0; out.w[1] = d1; out.w[2] = d2; out.w[3] = d3;
    if k3 != 0 { fe_add_p(out); }
}

fn fe_sub_in(a: Fe&, b: const Fe&) {
    let d0 = a.w[0] - b.w[0]; let k0: u64 = if a.w[0] < b.w[0] { 1 } else { 0 };
    let t1 = a.w[1] - b.w[1]; let k1a: u64 = if a.w[1] < b.w[1] { 1 } else { 0 };
    let d1 = t1 - k0;         let k1: u64 = k1a | (if t1 < k0 { 1 } else { 0 });
    let t2 = a.w[2] - b.w[2]; let k2a: u64 = if a.w[2] < b.w[2] { 1 } else { 0 };
    let d2 = t2 - k1;         let k2: u64 = k2a | (if t2 < k1 { 1 } else { 0 });
    let t3 = a.w[3] - b.w[3]; let k3a: u64 = if a.w[3] < b.w[3] { 1 } else { 0 };
    let d3 = t3 - k2;         let k3: u64 = k3a | (if t3 < k2 { 1 } else { 0 });
    a.w[0] = d0; a.w[1] = d1; a.w[2] = d2; a.w[3] = d3;
    if k3 != 0 { fe_add_p(a); }
}

fn fe_neg(a: const Fe&, out: Fe&) {
    if fe_is_zero(a) { out.w[0] = 0; out.w[1] = 0; out.w[2] = 0; out.w[3] = 0; return; }
    let d0 = PW0 - a.w[0];
    let t1 = PW1 - a.w[1]; let k1: u64 = if PW1 < a.w[1] { 1 } else { 0 };
    let t2 = 0 - a.w[2];   let k2a: u64 = if a.w[2] != 0 { 1 } else { 0 };
    let d2 = t2 - k1;      let k2: u64 = k2a | (if t2 < k1 { 1 } else { 0 });
    let d3 = PW3 - a.w[3] - k2;
    out.w[0] = d0; out.w[1] = t1; out.w[2] = d2; out.w[3] = d3;
}

fn fe_neg_in(a: Fe&) {
    if fe_is_zero(a) { return; }
    let d0 = PW0 - a.w[0];
    let t1 = PW1 - a.w[1]; let k1: u64 = if PW1 < a.w[1] { 1 } else { 0 };
    let t2 = 0 - a.w[2];   let k2a: u64 = if a.w[2] != 0 { 1 } else { 0 };
    let d2 = t2 - k1;      let k2: u64 = k2a | (if t2 < k1 { 1 } else { 0 });
    let d3 = PW3 - a.w[3] - k2;
    a.w[0] = d0; a.w[1] = t1; a.w[2] = d2; a.w[3] = d3;
}

// Portable 8x32-bit zero-multiply P-256 CIOS Montgomery row.
inline fn cios_step(ai: u64, b0: u64, b1: u64, b2: u64, b3: u64, b4: u64, b5: u64, b6: u64, b7: u64,
                    t0: u64&, t1: u64&, t2: u64&, t3: u64&, t4: u64&, t5: u64&, t6: u64&, t7: u64&, t8: u64&) {
    var u = t0 + ai * b0; t0 = u & M32;
    u = t1 + ai * b1 + (u >> 32); t1 = u & M32;
    u = t2 + ai * b2 + (u >> 32); t2 = u & M32;
    u = t3 + ai * b3 + (u >> 32); t3 = u & M32;
    u = t4 + ai * b4 + (u >> 32); t4 = u & M32;
    u = t5 + ai * b5 + (u >> 32); t5 = u & M32;
    u = t6 + ai * b6 + (u >> 32); t6 = u & M32;
    u = t7 + ai * b7 + (u >> 32); t7 = u & M32;
    u = t8 + (u >> 32); t8 = u & M32;
    let t9 = u >> 32;

    let m = t0;
    t0 = t1;
    t1 = t2;
    u = t3 + m; t2 = u & M32;
    u = t4 + (u >> 32); t3 = u & M32;
    u = t5 + (u >> 32); t4 = u & M32;
    u = t6 + m + (u >> 32); t5 = u & M32;
    let w = t7 + (u >> 32);
    u = (w & M32) + ((m << 32) - m);
    t6 = u & M32;
    u = t8 + (u >> 32) + (w >> 32);
    t7 = u & M32;
    t8 = t9 + (u >> 32);
}

const G_TBL_FLAT: u64[128] = [
    0x79e730d418a9143c, 0x75ba95fc5fedb601, 0x79fb732b77622510, 0x18905f76a53755c6,
    0xffac3f904eebc127, 0xb027f84a087d81fb, 0x66ad77dd87cbbc98, 0x26936a3fb6ff747e,
    0xbe1b8aaec45c61f5, 0x90ec649a94b9537d, 0x941cb5aad076c20c, 0xc9079605890523c8,
    0x0746354ea0173b4f, 0x2bd20213d23c00f7, 0xf43eaab50c23bb08, 0x13ba5119c3123e03,
    0x75c96e8f264e20e8, 0xabe6bfed59a7a841, 0x2cc09c0444c8eb00, 0xe05b3080f0c4e16b,
    0xea7d260a6245e404, 0x9de407956e7fdfe0, 0x1ff3a4158dac1ab5, 0x3e7090f1649c9073,
    0xccc425634b2ed709, 0x0e356769856fd30d, 0xbcbcd43f559e9811, 0x738477ac5395b759,
    0x72bcd8b7bc60055b, 0x03cc23ee56e27e4b, 0xee337424e4819370, 0xe2aa0e430ad3da09,
    0x97091dcbd53c5c9d, 0xf17624b6ac0a177b, 0xb0f139752cfe2dff, 0xc1a35c0a6c7a574e,
    0xfea912baa5659ae8, 0x68363aba25e1a16e, 0xb8842277752c41ac, 0xfe545c282897c3fc,
    0x562e4cecc135b208, 0x74e1b2654783f47d, 0x6d2a506c5a3f3b30, 0xecead9f4c16762fc,
    0xf4f876532de45068, 0x37c7a7e89e2e1f6e, 0xd0825fa2a3584069, 0xaf2cea7c1727bf42,
    0xa4a319acd837879f, 0x6fc1b49eed6b67b0, 0xe395993332f1f3af, 0x966742eb65432a2e,
    0x042c2af497e2feb4, 0xd36a42d7aebf7313, 0x49d2c9eb084ffdd7, 0x9f8aa54b2ef7c76a,
    0x5e5db46acb66e132, 0xf1be963a0d925880, 0x944a70270317b9e2, 0xe266f95948603d48,
    0xe2f73c696755ff89, 0xdd3cf7e7473017e6, 0x8ef5689d3cf7600d, 0x948dc4f8b1fc87b4,
    0xddf25357ce95560a, 0x8b4ab8e4ba19e45c, 0xd2e88688dd21f325, 0x8571ff1825885d85,
    0xb04c5c1fc983a7eb, 0x583e47ad0861fe1a, 0x788208311a2ee98e, 0xd5f06a29e587cc07,
    0xeb309b4ae7ba4f10, 0x73c568efe5eb882b, 0x3540a9877e7a1f68, 0x73a076bb2dd1e916,
    0x2847d0303f5b9d4d, 0x6742f2f25da67bdd, 0xef933bdc77c94195, 0xeaedd9156e240867,
    0x1eb7777aa45f3314, 0x56af7bedce5d45e3, 0x2b6e019a88b12f1a, 0x086659cdfd835f9b,
    0x1a7685612b944e88, 0x250f939ee57f61c8, 0x0c0daa891ead643d, 0x68930023e125b88e,
    0x35752b90c00ee17f, 0x68748390742ed2e3, 0x7cd06422bd1f5bc1, 0xfbc08769c9e7b797,
    0x40b8524f6383c45d, 0xd766355442a41b25, 0x64efa6de778a4797, 0x2042170a7079adf4,
    0x227d314693e79987, 0x0575bf30e89cb80e, 0x2f4e247f0d1883bb, 0xebd512263274c3d0,
    0x2d36e9e7dc4c696b, 0x5806244afba977c5, 0x85665e9be39508c1, 0xf720ee256d12597b,
    0xf29dd4b2e286e5b9, 0x1b0fadc083bb3c61, 0x7a75023e7fac29a4, 0xc086d5f1c9477fa3,
    0x0360a4fb9e4785a9, 0xe5fda49c27299f4a, 0x48068e1371ac2f71, 0x83d0687b9077666f,
    0x4b8dc9feb4966228, 0x96cc631243f43950, 0x12068859c9b731ee, 0x7b948dc356f79968,
    0x9200b7ba09895e70, 0x3bd0c66fddb7fb58, 0x2d97d10878eb4cbb, 0x2d431068d84bde31,
    0x98db66735c208899, 0x90472447a2fb18a3, 0x8a966939777c619f, 0x3798142a2a3be21b,
    0xd9e9fe814ea53299, 0x2d921ca298eb6028, 0xfaecedfd0c9803fc, 0xf38ae8914d7b4745,
];

fn shamir_hw(wnaf: const i8[:], g_tbl: const u64[:], q_pt: const u64[:], out_xz: u64[:]) -> bool {
    // OPTIONAL_P256_SHAMIR
    return false;
}

fn scalars_hw(s: const u64[:], e: const u64[:], r: const u64[:], out: u64[:]) -> bool {
    // OPTIONAL_P256_SCALARS
    return false;
}

fn fe_mul_hw(a: const Fe&, b: const Fe&, out: Fe&) -> bool {
    // OPTIONAL_P256_MUL
    return false;
}

fn fe_mul(a: const Fe&, b: const Fe&, out: Fe&) {
    if !force_portable && fe_mul_hw(a, b, out) { return; }
    let b0 = b.w[0] & M32; let b1 = b.w[0] >> 32;
    let b2 = b.w[1] & M32; let b3 = b.w[1] >> 32;
    let b4 = b.w[2] & M32; let b5 = b.w[2] >> 32;
    let b6 = b.w[3] & M32; let b7 = b.w[3] >> 32;
    var t0: u64 = 0; var t1: u64 = 0; var t2: u64 = 0; var t3: u64 = 0;
    var t4: u64 = 0; var t5: u64 = 0; var t6: u64 = 0; var t7: u64 = 0;
    var t8: u64 = 0;
    cios_step(a.w[0] & M32, b0, b1, b2, b3, b4, b5, b6, b7, t0, t1, t2, t3, t4, t5, t6, t7, t8);
    cios_step(a.w[0] >> 32, b0, b1, b2, b3, b4, b5, b6, b7, t0, t1, t2, t3, t4, t5, t6, t7, t8);
    cios_step(a.w[1] & M32, b0, b1, b2, b3, b4, b5, b6, b7, t0, t1, t2, t3, t4, t5, t6, t7, t8);
    cios_step(a.w[1] >> 32, b0, b1, b2, b3, b4, b5, b6, b7, t0, t1, t2, t3, t4, t5, t6, t7, t8);
    cios_step(a.w[2] & M32, b0, b1, b2, b3, b4, b5, b6, b7, t0, t1, t2, t3, t4, t5, t6, t7, t8);
    cios_step(a.w[2] >> 32, b0, b1, b2, b3, b4, b5, b6, b7, t0, t1, t2, t3, t4, t5, t6, t7, t8);
    cios_step(a.w[3] & M32, b0, b1, b2, b3, b4, b5, b6, b7, t0, t1, t2, t3, t4, t5, t6, t7, t8);
    cios_step(a.w[3] >> 32, b0, b1, b2, b3, b4, b5, b6, b7, t0, t1, t2, t3, t4, t5, t6, t7, t8);
    out.w[0] = t0 | (t1 << 32);
    out.w[1] = t2 | (t3 << 32);
    out.w[2] = t4 | (t5 << 32);
    out.w[3] = t6 | (t7 << 32);
    fe_reduce_once(out, t8);
}

inline fn fe_sqr(a: const Fe&, out: Fe&) {
    fe_mul(a, a, out);
}

// In-place Jacobian doubling for a = -3 (dbl-2001-b: 3M + 5S).
fn pt_dbl_in(p: Jac&, w: Work&) {
    if fe_is_zero(p.z) || fe_is_zero(p.y) { p.z = Fe {}; return; }
    fe_sqr(p.z, w.t0);
    fe_sqr(p.y, w.t1);
    fe_mul(p.x, w.t1, w.t2);
    fe_sub(p.x, w.t0, w.t3);
    fe_add(p.x, w.t0, w.t4);
    fe_mul(w.t3, w.t4, w.t5);
    fe_dbl(w.t5, w.t3);
    fe_add_in(w.t5, w.t3);

    fe_sqr(w.t5, w.x3);
    fe_dbl(w.t2, w.t3);
    fe_dbl(w.t3, w.t4);
    fe_dbl(w.t4, w.t3);
    fe_sub_in(w.x3, w.t3);

    fe_add(p.y, p.z, w.t6);
    fe_sqr(w.t6, w.z3);
    fe_sub_in(w.z3, w.t1);
    fe_sub_in(w.z3, w.t0);

    fe_sub(w.t4, w.x3, w.t3);
    fe_mul(w.t5, w.t3, w.y3);
    fe_sqr(w.t1, w.t3);
    fe_dbl_in(w.t3);
    fe_dbl_in(w.t3);
    fe_dbl_in(w.t3);
    fe_sub_in(w.y3, w.t3);

    p.x = w.x3; p.y = w.y3; p.z = w.z3;
}

// In-place mixed Jacobian + Affine addition (madd-2007-bl: 7M + 4S).
fn pt_add_mixed_in(p: Jac&, qx: const Fe&, qy: const Fe&, w: Work&) {
    if fe_is_zero(p.z) {
        p.x = qx; p.y = qy; p.z = FE_ONE;
        return;
    }
    fe_sqr(p.z, w.t0);
    fe_mul(qx, w.t0, w.t1);
    fe_mul(qy, p.z, w.t3);
    fe_mul(w.t3, w.t0, w.t2);
    fe_sub(w.t1, p.x, w.t4);
    fe_sub(w.t2, p.y, w.t3);
    fe_dbl(w.t3, w.t5);

    if fe_is_zero(w.t4) {
        if fe_is_zero(w.t5) { pt_dbl_in(p, w); }
        else { p.z = Fe {}; }
        return;
    }

    fe_sqr(w.t4, w.t6);
    fe_dbl(w.t6, w.t7);
    fe_dbl_in(w.t7);
    fe_mul(w.t4, w.t7, w.t8);
    fe_mul(p.x, w.t7, w.t9);

    fe_sqr(w.t5, w.x3);
    fe_sub_in(w.x3, w.t8);
    fe_dbl(w.t9, w.t3);
    fe_sub_in(w.x3, w.t3);

    fe_sub(w.t9, w.x3, w.t3);
    fe_mul(w.t5, w.t3, w.y3);
    fe_mul(p.y, w.t8, w.t10);
    fe_dbl_in(w.t10);
    fe_sub_in(w.y3, w.t10);

    fe_add(p.z, w.t4, w.t3);
    fe_sqr(w.t3, w.z3);
    fe_sub_in(w.z3, w.t0);
    fe_sub_in(w.z3, w.t6);

    p.x = w.x3; p.y = w.y3; p.z = w.z3;
}

// In-place full Jacobian + Jacobian addition (add-2007-bl: 11M + 5S).
fn pt_add_jac_in(p: Jac&, q: const Jac&, w: Work&) {
    if fe_is_zero(p.z) { p = q; return; }
    if fe_is_zero(q.z) { return; }
    fe_sqr(p.z, w.t0);
    fe_sqr(q.z, w.t1);
    fe_mul(p.x, w.t1, w.t2);
    fe_mul(q.x, w.t0, w.t3);
    fe_mul(p.y, q.z, w.t10);
    fe_mul(w.t10, w.t1, w.t4);
    fe_mul(q.y, p.z, w.t10);
    fe_mul(w.t10, w.t0, w.t5);
    fe_sub(w.t3, w.t2, w.t6);
    fe_sub(w.t5, w.t4, w.t10);
    fe_dbl(w.t10, w.t7);

    if fe_is_zero(w.t6) {
        if fe_is_zero(w.t7) { pt_dbl_in(p, w); }
        else { p.z = Fe {}; }
        return;
    }

    fe_dbl(w.t6, w.t10);
    fe_sqr(w.t10, w.t8);
    fe_mul(w.t6, w.t8, w.t9);
    fe_mul(w.t2, w.t8, w.t11);

    fe_sqr(w.t7, w.x3);
    fe_sub_in(w.x3, w.t9);
    fe_dbl(w.t11, w.t10);
    fe_sub_in(w.x3, w.t10);

    fe_sub(w.t11, w.x3, w.t10);
    fe_mul(w.t7, w.t10, w.y3);
    fe_mul(w.t4, w.t9, w.t10);
    fe_dbl_in(w.t10);
    fe_sub_in(w.y3, w.t10);

    fe_add(p.z, q.z, w.t10);
    fe_sqr(w.t10, w.t8);
    fe_sub_in(w.t8, w.t0);
    fe_sub_in(w.t8, w.t1);
    fe_mul(w.t8, w.t6, w.z3);

    p.x = w.x3; p.y = w.y3; p.z = w.z3;
}

// --- Scalar arithmetic mod n (order of P-256) ---

fn n_lt(a: const u64[:]) -> bool {
    let nv: u64[8] = [N0, N1, N2, N3, N4, N5, N6, N7];
    var i = 7;
    while i >= 0 {
        if a[i] != nv[i] { return a[i] < nv[i]; }
        i -= 1;
    }
    return false;
}

fn n_is_zero(a: const u64[:]) -> bool {
    return (a[0] | a[1] | a[2] | a[3] | a[4] | a[5] | a[6] | a[7]) == 0;
}

fn n_cmp(a: const u64[:], b: const u64[:]) -> i64 {
    var i = 7;
    while i >= 0 {
        if a[i] != b[i] { return if a[i] > b[i] { 1 } else { -1 }; }
        i -= 1;
    }
    return 0;
}

fn n_sub_raw(a: u64[:], b: const u64[:]) -> u64 {
    var borrow: u64 = 0;
    for i in 8 {
        let d = a[i] - b[i] - borrow;
        a[i] = d & M32;
        borrow = d >> 63;
    }
    return borrow;
}

fn n_add_n(a: u64[:]) -> u64 {
    let nv: u64[8] = [N0, N1, N2, N3, N4, N5, N6, N7];
    var c: u64 = 0;
    for i in 8 {
        let u = a[i] + nv[i] + c;
        a[i] = u & M32;
        c = u >> 32;
    }
    return c;
}

fn n_shr1(a: u64[:], top_bit: u64) {
    for i in 7 {
        a[i] = (a[i] >> 1) | ((a[i + 1] & 1) << 31);
    }
    a[7] = (a[7] >> 1) | (top_bit << 31);
}

fn n_sub_mod(a: u64[:], b: const u64[:]) {
    if n_sub_raw(a, b) != 0 { let _ = n_add_n(a); }
}

const NW0: u64 = 0xf3b9cac2fc632551;
const NW1: u64 = 0xbce6faada7179e84;
const NW2: u64 = 0xffffffffffffffff;
const NW3: u64 = 0xffffffff00000000;

fn n_inv(s: const u64[:], out: u64[:]) -> bool {
    var u0 = s[0] | (s[1] << 32);
    var u1 = s[2] | (s[3] << 32);
    var u2 = s[4] | (s[5] << 32);
    var u3 = s[6] | (s[7] << 32);
    var v0 = NW0; var v1 = NW1; var v2 = NW2; var v3 = NW3;
    var x0: u64 = 1; var x1: u64 = 0; var x2: u64 = 0; var x3: u64 = 0;
    var y0: u64 = 0; var y1: u64 = 0; var y2: u64 = 0; var y3: u64 = 0;
    loop {
        if u0 == 1 && (u1 | u2 | u3) == 0 {
            out[0] = x0 & M32; out[1] = x0 >> 32; out[2] = x1 & M32; out[3] = x1 >> 32;
            out[4] = x2 & M32; out[5] = x2 >> 32; out[6] = x3 & M32; out[7] = x3 >> 32;
            return true;
        }
        if v0 == 1 && (v1 | v2 | v3) == 0 {
            out[0] = y0 & M32; out[1] = y0 >> 32; out[2] = y1 & M32; out[3] = y1 >> 32;
            out[4] = y2 & M32; out[5] = y2 >> 32; out[6] = y3 & M32; out[7] = y3 >> 32;
            return true;
        }
        while (u0 & 1) == 0 {
            u0 = (u0 >> 1) | (u1 << 63); u1 = (u1 >> 1) | (u2 << 63);
            u2 = (u2 >> 1) | (u3 << 63); u3 = u3 >> 1;
            var c: u64 = 0;
            if (x0 & 1) != 0 {
                let s0 = x0 + NW0; let c0: u64 = if s0 < x0 { 1 } else { 0 };
                let t1 = x1 + NW1; let c1a: u64 = if t1 < x1 { 1 } else { 0 };
                let s1 = t1 + c0;  let c1: u64 = c1a | (if s1 < t1 { 1 } else { 0 });
                let t2 = x2 + NW2; let c2a: u64 = if t2 < x2 { 1 } else { 0 };
                let s2 = t2 + c1;  let c2: u64 = c2a | (if s2 < t2 { 1 } else { 0 });
                let t3 = x3 + NW3; let c3a: u64 = if t3 < x3 { 1 } else { 0 };
                let s3 = t3 + c2;  c = c3a | (if s3 < t3 { 1 } else { 0 });
                x0 = s0; x1 = s1; x2 = s2; x3 = s3;
            }
            x0 = (x0 >> 1) | (x1 << 63); x1 = (x1 >> 1) | (x2 << 63);
            x2 = (x2 >> 1) | (x3 << 63); x3 = (x3 >> 1) | (c << 63);
        }
        while (v0 & 1) == 0 {
            v0 = (v0 >> 1) | (v1 << 63); v1 = (v1 >> 1) | (v2 << 63);
            v2 = (v2 >> 1) | (v3 << 63); v3 = v3 >> 1;
            var c: u64 = 0;
            if (y0 & 1) != 0 {
                let s0 = y0 + NW0; let c0: u64 = if s0 < y0 { 1 } else { 0 };
                let t1 = y1 + NW1; let c1a: u64 = if t1 < y1 { 1 } else { 0 };
                let s1 = t1 + c0;  let c1: u64 = c1a | (if s1 < t1 { 1 } else { 0 });
                let t2 = y2 + NW2; let c2a: u64 = if t2 < y2 { 1 } else { 0 };
                let s2 = t2 + c1;  let c2: u64 = c2a | (if s2 < t2 { 1 } else { 0 });
                let t3 = y3 + NW3; let c3a: u64 = if t3 < y3 { 1 } else { 0 };
                let s3 = t3 + c2;  c = c3a | (if s3 < t3 { 1 } else { 0 });
                y0 = s0; y1 = s1; y2 = s2; y3 = s3;
            }
            y0 = (y0 >> 1) | (y1 << 63); y1 = (y1 >> 1) | (y2 << 63);
            y2 = (y2 >> 1) | (y3 << 63); y3 = (y3 >> 1) | (c << 63);
        }
        let ge = if u3 != v3 { u3 > v3 } else if u2 != v2 { u2 > v2 } else if u1 != v1 { u1 > v1 } else { u0 >= v0 };
        if ge {
            let d0 = u0 - v0; let k0: u64 = if u0 < v0 { 1 } else { 0 };
            let t1 = u1 - v1; let k1a: u64 = if u1 < v1 { 1 } else { 0 };
            let d1 = t1 - k0; let k1: u64 = k1a | (if t1 < k0 { 1 } else { 0 });
            let t2 = u2 - v2; let k2a: u64 = if u2 < v2 { 1 } else { 0 };
            let d2 = t2 - k1; let k2: u64 = k2a | (if t2 < k1 { 1 } else { 0 });
            u0 = d0; u1 = d1; u2 = d2; u3 = u3 - v3 - k2;

            let e0 = x0 - y0; let b0: u64 = if x0 < y0 { 1 } else { 0 };
            let q1 = x1 - y1; let b1a: u64 = if x1 < y1 { 1 } else { 0 };
            let e1 = q1 - b0; let b1: u64 = b1a | (if q1 < b0 { 1 } else { 0 });
            let q2 = x2 - y2; let b2a: u64 = if x2 < y2 { 1 } else { 0 };
            let e2 = q2 - b1; let b2: u64 = b2a | (if q2 < b1 { 1 } else { 0 });
            let q3 = x3 - y3; let b3a: u64 = if x3 < y3 { 1 } else { 0 };
            let e3 = q3 - b2; let b3: u64 = b3a | (if q3 < b2 { 1 } else { 0 });
            x0 = e0; x1 = e1; x2 = e2; x3 = e3;
            if b3 != 0 {
                let s0 = x0 + NW0; let c0: u64 = if s0 < x0 { 1 } else { 0 };
                let r1 = x1 + NW1; let c1a: u64 = if r1 < x1 { 1 } else { 0 };
                let s1 = r1 + c0;  let c1: u64 = c1a | (if s1 < r1 { 1 } else { 0 });
                let r2 = x2 + NW2; let c2a: u64 = if r2 < x2 { 1 } else { 0 };
                let s2 = r2 + c1;  let c2: u64 = c2a | (if s2 < r2 { 1 } else { 0 });
                x0 = s0; x1 = s1; x2 = s2; x3 = x3 + NW3 + c2;
            }
        } else {
            let d0 = v0 - u0; let k0: u64 = if v0 < u0 { 1 } else { 0 };
            let t1 = v1 - u1; let k1a: u64 = if v1 < u1 { 1 } else { 0 };
            let d1 = t1 - k0; let k1: u64 = k1a | (if t1 < k0 { 1 } else { 0 });
            let t2 = v2 - u2; let k2a: u64 = if v2 < u2 { 1 } else { 0 };
            let d2 = t2 - k1; let k2: u64 = k2a | (if t2 < k1 { 1 } else { 0 });
            v0 = d0; v1 = d1; v2 = d2; v3 = v3 - u3 - k2;

            let e0 = y0 - x0; let b0: u64 = if y0 < x0 { 1 } else { 0 };
            let q1 = y1 - x1; let b1a: u64 = if y1 < x1 { 1 } else { 0 };
            let e1 = q1 - b0; let b1: u64 = b1a | (if q1 < b0 { 1 } else { 0 });
            let q2 = y2 - x2; let b2a: u64 = if y2 < x2 { 1 } else { 0 };
            let e2 = q2 - b1; let b2: u64 = b2a | (if q2 < b1 { 1 } else { 0 });
            let q3 = y3 - x3; let b3a: u64 = if y3 < x3 { 1 } else { 0 };
            let e3 = q3 - b2; let b3: u64 = b3a | (if q3 < b2 { 1 } else { 0 });
            y0 = e0; y1 = e1; y2 = e2; y3 = e3;
            if b3 != 0 {
                let s0 = y0 + NW0; let c0: u64 = if s0 < y0 { 1 } else { 0 };
                let r1 = y1 + NW1; let c1a: u64 = if r1 < y1 { 1 } else { 0 };
                let s1 = r1 + c0;  let c1: u64 = c1a | (if s1 < r1 { 1 } else { 0 });
                let r2 = y2 + NW2; let c2a: u64 = if r2 < y2 { 1 } else { 0 };
                let s2 = r2 + c1;  let c2: u64 = c2a | (if s2 < r2 { 1 } else { 0 });
                y0 = s0; y1 = s1; y2 = s2; y3 = y3 + NW3 + c2;
            }
        }
    }
}

fn n_mont_mul(a: const u64[:], b: const u64[:], out: u64[:]) {
    let nv: u64[8] = [N0, N1, N2, N3, N4, N5, N6, N7];
    var t: u64[10] = [0; 10];
    for i in 8 {
        var c: u64 = 0;
        let ai = a[i];
        for j in 8 {
            let u = t[j] + ai * b[j] + c;
            t[j] = u & M32;
            c = u >> 32;
        }
        let u8v = t[8] + c;
        t[8] = u8v & M32;
        t[9] = u8v >> 32;

        let m = (t[0] * N0I) & M32;
        c = (t[0] + m * nv[0]) >> 32;
        for j in 1..8 {
            let u = t[j] + m * nv[j] + c;
            t[j - 1] = u & M32;
            c = u >> 32;
        }
        let u7 = t[8] + c;
        t[7] = u7 & M32;
        t[8] = t[9] + (u7 >> 32);
        t[9] = 0;
    }
    for i in 8 { out[i] = t[i]; }
    if t[8] != 0 || !n_lt(out) { let _ = n_sub_raw(out, nv); }
}

fn n_mul(a: const u64[:], b: const u64[:], out: u64[:]) {
    let r2n: u64[8] = [0xbe79eea2, 0x83244c95, 0x49bd6fa6, 0x4699799c,
                       0x2b6bec59, 0x2845b239, 0xf3d95620, 0x66e12d94];
    var tmp: u64[8] = [0; 8];
    n_mont_mul(a, b, tmp);
    n_mont_mul(tmp, r2n, out);
}

fn compute_wnaf4(k0_in: u64, k1_in: u64, k2_in: u64, k3_in: u64, w: i64, digits: i8[:]) -> i64 {
    var k0 = k0_in;
    var k1 = k1_in;
    var k2 = k2_in;
    var k3 = k3_in;
    var k4: u64 = 0;
    let half: i64 = 1 << (w - 1);
    let mask: u64 = ((1 << w) - 1) as! u64;
    let modw: i64 = 1 << w;
    var top: i64 = -1;
    for i in 257 {
        if (k0 & 1) != 0 {
            var d = (k0 & mask) as i64;
            if d >= half {
                d -= modw;
                let add = (-d) as u64;
                let nk0 = k0 + add;
                if nk0 < k0 {
                    k1 += 1;
                    if k1 == 0 {
                        k2 += 1;
                        if k2 == 0 {
                            k3 += 1;
                            if k3 == 0 { k4 += 1; }
                        }
                    }
                }
                k0 = nk0;
            } else {
                k0 -= d as u64;
            }
            digits[i] = d as! i8;
            top = i;
        } else {
            digits[i] = 0;
        }
        k0 = (k0 >> 1) | (k1 << 63);
        k1 = (k1 >> 1) | (k2 << 63);
        k2 = (k2 >> 1) | (k3 << 63);
        k3 = (k3 >> 1) | (k4 << 63);
        k4 = k4 >> 1;
    }
    return top;
}

fn compute_wnaf(s: const u64[:], w: i64, digits: i8[:]) -> i64 {
    return compute_wnaf4(s[0] | (s[1] << 32), s[2] | (s[3] << 32),
                         s[4] | (s[5] << 32), s[6] | (s[7] << 32), w, digits);
}

inline fn fe4_lt_n(w: const u64[:]) -> bool {
    if w[3] != NW3 { return w[3] < NW3; }
    if w[2] != NW2 { return w[2] < NW2; }
    if w[1] != NW1 { return w[1] < NW1; }
    return w[0] < NW0;
}

inline fn fe4_sub_n(w: u64[:]) {
    let d0 = w[0] - NW0; let b0: u64 = if w[0] < NW0 { 1 } else { 0 };
    let t1 = w[1] - NW1; let b1a: u64 = if w[1] < NW1 { 1 } else { 0 };
    let d1 = t1 - b0;    let b1: u64 = b1a | (if t1 < b0 { 1 } else { 0 });
    let t2 = w[2] - NW2; let b2a: u64 = if w[2] < NW2 { 1 } else { 0 };
    let d2 = t2 - b1;    let b2: u64 = b2a | (if t2 < b1 { 1 } else { 0 });
    w[0] = d0; w[1] = d1; w[2] = d2; w[3] = w[3] - NW3 - b2;
}

fn load_g_table(idx: i64, gx: Fe&, gy: Fe&) {
    let base = idx * 4;
    gx.w[0] = GX_TBL[base];     gx.w[1] = GX_TBL[base + 1]; gx.w[2] = GX_TBL[base + 2]; gx.w[3] = GX_TBL[base + 3];
    gy.w[0] = GY_TBL[base];     gy.w[1] = GY_TBL[base + 1]; gy.w[2] = GY_TBL[base + 2]; gy.w[3] = GY_TBL[base + 3];
}

// Public-only ECDSA verification over P-256.
fn verify_digest(pk: const u8[:], digest: const u8[:], sig: const u8[:]) -> bool {
    if pk.len != 65 || pk[0] != 4 || sig.len != 64 || digest.len < 32 { return false; }

    var qx_raw = Fe {}; var qy_raw = Fe {};
    fe_from_be(pk[1..33], qx_raw);
    fe_from_be(pk[33..65], qy_raw);
    if !fe_lt_p(qx_raw) || !fe_lt_p(qy_raw) { return false; }

    var qx = Fe {}; var qy = Fe {};
    fe_mul(qx_raw, FE_R2, qx);
    fe_mul(qy_raw, FE_R2, qy);
    var lhs = Fe {}; var rhs = Fe {}; var t1 = Fe {}; var t2 = Fe {};
    fe_sqr(qy, lhs);
    fe_sqr(qx, t1);
    fe_mul(t1, qx, rhs);
    fe_dbl(qx, t1);
    fe_add(t1, qx, t2);
    fe_sub_in(rhs, t2);
    fe_add_in(rhs, FE_B);
    if !fe_eq(lhs, rhs) { return false; }

    var r_fe = Fe {}; var s_fe = Fe {};
    fe_from_be(sig[..32], r_fe);
    fe_from_be(sig[32..64], s_fe);
    if fe_is_zero(r_fe) || !fe4_lt_n(r_fe.w) || fe_is_zero(s_fe) || !fe4_lt_n(s_fe.w) { return false; }

    var e_fe = Fe {};
    fe_from_be(digest[..32], e_fe);
    if !fe4_lt_n(e_fe.w) { fe4_sub_n(e_fe.w); }

    var naf: i8[514] = [0; 514];
    var top1: i64 = -1;
    var top2: i64 = -1;
    var sc_done = false;
    if !force_portable {
        var u12: u64[8] = [0; 8];
        if scalars_hw(s_fe.w, e_fe.w, r_fe.w, u12) {
            top1 = compute_wnaf4(u12[0], u12[1], u12[2], u12[3], 6, naf[..257]);
            top2 = compute_wnaf4(u12[4], u12[5], u12[6], u12[7], 4, naf[257..514]);
            sc_done = true;
        }
    }
    if !sc_done {
        var r_sc: u64[8] = [r_fe.w[0] & M32, r_fe.w[0] >> 32, r_fe.w[1] & M32, r_fe.w[1] >> 32,
                            r_fe.w[2] & M32, r_fe.w[2] >> 32, r_fe.w[3] & M32, r_fe.w[3] >> 32];
        var s_sc: u64[8] = [s_fe.w[0] & M32, s_fe.w[0] >> 32, s_fe.w[1] & M32, s_fe.w[1] >> 32,
                            s_fe.w[2] & M32, s_fe.w[2] >> 32, s_fe.w[3] & M32, s_fe.w[3] >> 32];
        var e_sc: u64[8] = [e_fe.w[0] & M32, e_fe.w[0] >> 32, e_fe.w[1] & M32, e_fe.w[1] >> 32,
                            e_fe.w[2] & M32, e_fe.w[2] >> 32, e_fe.w[3] & M32, e_fe.w[3] >> 32];
        var w_sc: u64[8] = [0; 8];
        if !n_inv(s_sc, w_sc) { return false; }
        var u1_sc: u64[8] = [0; 8];
        var u2_sc: u64[8] = [0; 8];
        n_mul(e_sc, w_sc, u1_sc);
        n_mul(r_sc, w_sc, u2_sc);
        top1 = compute_wnaf(u1_sc, 6, naf[..257]);
        top2 = compute_wnaf(u2_sc, 4, naf[257..514]);
    }
    let top = if top1 > top2 { top1 } else { top2 };
    if top < 0 { return false; }

    var acc = Jac {};
    var hw_done = false;
    if !force_portable {
        let q_pt: u64[8] = [qx.w[0], qx.w[1], qx.w[2], qx.w[3], qy.w[0], qy.w[1], qy.w[2], qy.w[3]];
        var out_xz: u64[8] = [0; 8];
        if shamir_hw(naf, G_TBL_FLAT, q_pt, out_xz) {
            acc.x.w[0] = out_xz[0]; acc.x.w[1] = out_xz[1]; acc.x.w[2] = out_xz[2]; acc.x.w[3] = out_xz[3];
            acc.z.w[0] = out_xz[4]; acc.z.w[1] = out_xz[5]; acc.z.w[2] = out_xz[6]; acc.z.w[3] = out_xz[7];
            hw_done = true;
        }
    }
    if !hw_done {
        var wk = Work {};
        var q2 = Jac { x: qx, y: qy, z: FE_ONE };
        pt_dbl_in(q2, wk);
        var q3 = q2;
        pt_add_mixed_in(q3, qx, qy, wk);
        var q5 = q3;
        pt_add_jac_in(q5, q2, wk);
        var q7 = q5;
        pt_add_jac_in(q7, q2, wk);

        var gx = Fe {}; var gy = Fe {}; var ny = Fe {};
        var qtmp = Jac {};
        var i = top;
        while i >= 0 {
            if i < top { pt_dbl_in(acc, wk); }
            let d1 = naf[i] as i64;
            if d1 != 0 {
                if d1 > 0 {
                    load_g_table((d1 - 1) / 2, gx, gy);
                    pt_add_mixed_in(acc, gx, gy, wk);
                } else {
                    load_g_table((-d1 - 1) / 2, gx, gy);
                    fe_neg(gy, ny);
                    pt_add_mixed_in(acc, gx, ny, wk);
                }
            }
            let d2 = naf[257 + i] as i64;
            if d2 != 0 {
                if d2 == 1 {
                    pt_add_mixed_in(acc, qx, qy, wk);
                } else if d2 == -1 {
                    fe_neg(qy, ny);
                    pt_add_mixed_in(acc, qx, ny, wk);
                } else {
                    let mag = if d2 > 0 { d2 } else { -d2 };
                    qtmp = if mag == 3 { q3 } else if mag == 5 { q5 } else { q7 };
                    if d2 < 0 { fe_neg_in(qtmp.y); }
                    pt_add_jac_in(acc, qtmp, wk);
                }
            }
            i -= 1;
        }
    }

    if fe_is_zero(acc.z) { return false; }

    var z2 = Fe {};
    fe_sqr(acc.z, z2);
    var r_mont = Fe {}; var target = Fe {};
    fe_mul(r_fe, FE_R2, r_mont);
    fe_mul(r_mont, z2, target);
    if fe_eq(acc.x, target) { return true; }

    // Check second representative r + n when r < p - n.
    let nw0: u64 = 0xf3b9cac2fc632551;
    let nw1: u64 = 0xbce6faada7179e84;
    let nw2: u64 = 0xffffffffffffffff;
    let nw3: u64 = 0xffffffff00000000;
    var rn = Fe {};
    let s0 = r_fe.w[0] + nw0; let c0: u64 = if s0 < r_fe.w[0] { 1 } else { 0 };
    let u1 = r_fe.w[1] + nw1; let c1a: u64 = if u1 < r_fe.w[1] { 1 } else { 0 };
    let s1 = u1 + c0;         let c1: u64 = c1a | (if s1 < u1 { 1 } else { 0 });
    let u2 = r_fe.w[2] + nw2; let c2a: u64 = if u2 < r_fe.w[2] { 1 } else { 0 };
    let s2 = u2 + c1;         let c2: u64 = c2a | (if s2 < u2 { 1 } else { 0 });
    let u3 = r_fe.w[3] + nw3; let c3a: u64 = if u3 < r_fe.w[3] { 1 } else { 0 };
    let s3 = u3 + c2;         let c3: u64 = c3a | (if s3 < u3 { 1 } else { 0 });
    rn.w[0] = s0; rn.w[1] = s1; rn.w[2] = s2; rn.w[3] = s3;
    if c3 == 0 && fe_lt_p(rn) {
        fe_mul(rn, FE_R2, r_mont);
        fe_mul(r_mont, z2, target);
        if fe_eq(acc.x, target) { return true; }
    }
    return false;
}
