/*
 * tests/test_ota_sig.c — unit tests for Ed25519 OTA signature verification.
 *
 * Deterministic vectors; no runtime key generation.
 * Build: make -C daemon test_ota_sig
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../crypto/ed25519_verify.h"

static const char TEST_PUBKEY_HEX[65] =
    "023d5f5545276ff173d6147cf4f8b4230706e2847b7e013e5ea443eb934b04b4";

static const char TEST_SIG_HEX[129] =
    "abf6aba209fa5b321f1c953278e690c4f8c73a10f6907a9ab0b8b3369c15434c"
    "469b3b6343138f09e43fbaef101658e752bbe9da564b80bfa9d24957f0cd7c0e";

static const char WRONG_PUBKEY_HEX[65] =
    "f5863b849a47229e55c6447471fd14a7a019915fd8d787c0d8ffd6873bf812ae";

static const uint8_t TEST_MSG[] = "pwn4c-test-artifact";
#define TEST_MSG_LEN (sizeof(TEST_MSG) - 1)

static void test_valid_signature(void)
{
    int ok = ed25519_verify_hex(TEST_PUBKEY_HEX, TEST_SIG_HEX,
                                TEST_MSG, TEST_MSG_LEN);
    assert(ok && "valid signature must verify");
    printf("PASS: valid signature\n");
}

static void test_tampered_byte(void)
{
    uint8_t tampered[TEST_MSG_LEN];
    int ok;

    memcpy(tampered, TEST_MSG, TEST_MSG_LEN);
    tampered[0] ^= 0xFF;

    ok = ed25519_verify_hex(TEST_PUBKEY_HEX, TEST_SIG_HEX,
                            tampered, TEST_MSG_LEN);
    assert(!ok && "tampered message must fail verification");
    printf("PASS: tampered byte rejected\n");
}

static void test_wrong_key(void)
{
    int ok = ed25519_verify_hex(WRONG_PUBKEY_HEX, TEST_SIG_HEX,
                                TEST_MSG, TEST_MSG_LEN);
    assert(!ok && "wrong pubkey must fail verification");
    printf("PASS: wrong key rejected\n");
}

static void test_missing_pubkey_null(void)
{
    int ok = ed25519_verify_hex(NULL, TEST_SIG_HEX, TEST_MSG, TEST_MSG_LEN);
    assert(!ok && "NULL pubkey must fail closed");
    printf("PASS: NULL pubkey fails closed\n");
}

static void test_missing_pubkey_empty(void)
{
    int ok = ed25519_verify_hex("", TEST_SIG_HEX, TEST_MSG, TEST_MSG_LEN);
    assert(!ok && "empty pubkey must fail closed");
    printf("PASS: empty pubkey fails closed\n");
}

static void test_invalid_hex_in_sig(void)
{
    char bad_sig[129];
    int ok;

    memcpy(bad_sig, TEST_SIG_HEX, 129);
    bad_sig[0] = 'z';

    ok = ed25519_verify_hex(TEST_PUBKEY_HEX, bad_sig, TEST_MSG, TEST_MSG_LEN);
    assert(!ok && "invalid hex in signature must fail");
    printf("PASS: invalid hex in signature rejected\n");
}

int main(void)
{
    printf("--- test_ota_sig ---\n");
    test_valid_signature();
    test_tampered_byte();
    test_wrong_key();
    test_missing_pubkey_null();
    test_missing_pubkey_empty();
    test_invalid_hex_in_sig();
    printf("All tests passed.\n");
    return 0;
}
