// Independent DD reference process only. Build against pinned host/native.
// No candidate code, scheduler imports or production input.
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "crypto.c"

#ifdef NDEBUG
#error "Reference assertions required"
#endif

#define VIEW(p, n) ((Bytes){(uint8_t *)(p), (n)})
#define TEXT(s) VIEW((s), sizeof(s)-1)

static void expect(Bytes out, const char *hex) {
    assert(strlen(hex) == 2*out.len && out.len <= 64);
    char value[129];
    for (size_t i=0; i<out.len; ++i)
        snprintf(value+2*i, 3, "%02x", (unsigned)out.ptr[i]);
    assert(strcmp(value, hex) == 0);
}

static void hashes(void) {
    // FIPS 180 SHA examples for abc. RFC 2202 and RFC 4231 case 1.
    const char *digests[] = {
        "a9993e364706816aba3e25717850c26c9cd0d89d",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
        "8086072ba1e7cc2358baeca134c825a7",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    };
    const char *macs[] = {
        "b617318655057264e28bc0b6fb378c8ef146be00",
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c"
        "faea9ea9076ede7f4af152e8b2fa9cb6",
        "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
        "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
    };
    uint8_t key[20], buf[64];
    memset(key, 0x0b, sizeof key);
    for (int i=0; i<4; ++i) {
        Bytes out = VIEW(buf, strlen(digests[i])/2);
        assert(evp_digest(i+1, TEXT("abc"), out));
        expect(out, digests[i]);
        assert(evp_hmac(i+1, VIEW(key,20), TEXT("Hi There"), out));
        expect(out, macs[i]);
        out.len--;
        assert(!evp_digest(i+1, TEXT("abc"), out));
        assert(!evp_hmac(i+1, VIEW(key,20), TEXT("Hi There"), out));
    }
    assert(!evp_digest(5, TEXT("abc"), VIEW(buf,32)));
}

static void derive(void) {
    // RFC 6070 and RFC 5869 appendix A.1
    uint8_t buf[42], ikm[22], salt[13], info[10];
    assert(evp_pbkdf2(1,2,TEXT("password"),TEXT("salt"),VIEW(buf,20)));
    expect(VIEW(buf,20),"ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957");
    assert(!evp_pbkdf2(1,0,TEXT("password"),TEXT("salt"),VIEW(buf,20)));
    assert(!evp_pbkdf2(1,INT_MAX+1LL,TEXT("password"),TEXT("salt"),VIEW(buf,20)));
    memset(ikm,0x0b,sizeof ikm);
    for (int i=0; i<13; ++i) salt[i]=i;
    for (int i=0; i<10; ++i) info[i]=0xf0+i;
    assert(evp_hkdf(2,VIEW(ikm,22),VIEW(salt,13),VIEW(info,10),VIEW(buf,42)));
    expect(VIEW(buf,42),"3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                        "34007208d5b887185865");
    assert(!evp_hkdf(0,VIEW(ikm,22),VIEW(salt,13),VIEW(info,10),VIEW(buf,42)));
}

static void gcm_vectors(size_t width, const char *expected) {
    // NIST GCM single zero block, empty AAD, all-zero key and 96-bit IV.
    uint8_t zero[32]={0}, encoded[32], plain[16];
    Bytes key=VIEW(zero,width), iv=VIEW(zero,12), out=VIEW(plain,16);
    for (int tag=4; tag<=16; ++tag) {
        Bytes wire=VIEW(encoded,16+tag);
        assert(evp_gcm(1,tag,key,iv,TEXT(""),VIEW(zero,16),wire));
        char prefix[65]={0};
        memcpy(prefix,expected,2*wire.len);
        expect(wire,prefix);
        assert(evp_gcm(0,tag,key,iv,TEXT(""),wire,out));
        assert(!memcmp(plain,zero,16));
        // Use nonzero plaintext to make attempted plaintext release visible.
        memset(plain,0xa5,16);
        assert(evp_gcm(1,tag,key,iv,TEXT("aad"),out,wire));
        encoded[wire.len-1]^=1;
        assert(!evp_gcm(0,tag,key,iv,TEXT("aad"),wire,out));
        assert(!memcmp(plain,zero,16));
    }
    assert(!evp_gcm(1,16,key,VIEW(zero,11),TEXT(""),out,VIEW(encoded,32)));
    assert(!evp_gcm(1,16,VIEW(zero,24),iv,TEXT(""),out,VIEW(encoded,32)));
    assert(!evp_gcm(1,16,key,iv,TEXT(""),out,VIEW(encoded,31)));
}

int main(void) {
    puts(OpenSSL_version(OPENSSL_VERSION));
    hashes();
    derive();
    gcm_vectors(16,"0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf");
    gcm_vectors(32,"cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919");
    puts("STOCK ONLY digest, HMAC, PBKDF2, HKDF, AES-GCM and negative controls");
}
