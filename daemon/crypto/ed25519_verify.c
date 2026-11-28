#include "ed25519_verify.h"
#include "sha512.h"
#include "../third_party/monocypher/monocypher.h"

#include <string.h>

bool hex_decode(const char *hex, uint8_t *out, size_t n_bytes)
{
    size_t i;
    for (i = 0; i < n_bytes; i++) {
        unsigned int hi, lo;
        char ch;

        ch = hex[i * 2];
        if      (ch >= '0' && ch <= '9') hi = (unsigned int)(ch - '0');
        else if (ch >= 'a' && ch <= 'f') hi = (unsigned int)(ch - 'a' + 10);
        else if (ch >= 'A' && ch <= 'F') hi = (unsigned int)(ch - 'A' + 10);
        else return false;

        ch = hex[i * 2 + 1];
        if      (ch >= '0' && ch <= '9') lo = (unsigned int)(ch - '0');
        else if (ch >= 'a' && ch <= 'f') lo = (unsigned int)(ch - 'a' + 10);
        else if (ch >= 'A' && ch <= 'F') lo = (unsigned int)(ch - 'A' + 10);
        else return false;

        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

bool ed25519_verify_hex(const char *pubkey_hex,
                        const char *sig_hex,
                        const uint8_t *msg,
                        size_t msg_len)
{
    uint8_t    pubkey[32];
    uint8_t    sig[64];
    uint8_t    digest[64];
    uint8_t    h[32];
    sha512_ctx ctx;

    if (!pubkey_hex || !sig_hex || !msg) return false;
    if (strlen(pubkey_hex) != 64u) return false;
    if (strlen(sig_hex)    != 128u) return false;

    if (!hex_decode(pubkey_hex, pubkey, 32)) return false;
    if (!hex_decode(sig_hex,    sig,    64)) return false;

    sha512_init(&ctx);
    sha512_update(&ctx, sig, 32u);
    sha512_update(&ctx, pubkey, 32u);
    sha512_update(&ctx, msg, msg_len);
    sha512_final(&ctx, digest);

    crypto_eddsa_reduce(h, digest);
    return crypto_eddsa_check_equation(sig, pubkey, h) == 0;
}
