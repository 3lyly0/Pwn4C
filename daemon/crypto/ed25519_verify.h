#ifndef PWN4C_ED25519_VERIFY_H
#define PWN4C_ED25519_VERIFY_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

bool ed25519_verify_hex(const char *pubkey_hex,
                        const char *sig_hex,
                        const uint8_t *msg,
                        size_t msg_len);

bool hex_decode(const char *hex, uint8_t *out, size_t n_bytes);

#endif /* PWN4C_ED25519_VERIFY_H */
