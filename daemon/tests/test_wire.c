#include "control/frame.h"

#include <stdio.h>
#include <string.h>

static int g_fail;

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL %s\n", msg);
        g_fail = 1;
    }
}

static void test_roundtrip_and_split(void)
{
    pwn4c_v1_Frame in = pwn4c_v1_Frame_init_zero;
    pwn4c_v1_Frame out = pwn4c_v1_Frame_init_zero;
    uint8_t buf[64];
    size_t len = 0;
    wire_rx_t rx;
    size_t i;

    in.which_body = pwn4c_v1_Frame_request_tag;
    memcpy(in.body.request.id, "cmd-1", 6);
    in.body.request.which_params = pwn4c_v1_Request_get_status_tag;
    expect(wire_encode(&in, buf, sizeof(buf), &len) == 0, "encode");
    expect(len > 4 && buf[0] == 0, "length prefix");

    wire_rx_reset(&rx);
    for (i = 0; i < len - 1; i++) {
        expect(wire_feed(&rx, &buf[i], 1, &out) == 0, "partial");
    }
    expect(wire_feed(&rx, &buf[len - 1], 1, &out) == 1, "complete");
    expect(out.which_body == pwn4c_v1_Frame_request_tag, "body");
    expect(strcmp(out.body.request.id, "cmd-1") == 0, "id");
    expect(out.body.request.which_params == pwn4c_v1_Request_get_status_tag,
           "params");
}

static void test_reject(void)
{
    wire_rx_t rx;
    pwn4c_v1_Frame out = pwn4c_v1_Frame_init_zero;
    uint8_t zero[4] = {0, 0, 0, 0};
    uint8_t big[4] = {0, 0, 0x40, 0x01}; /* 16385 */
    uint8_t garbage[8] = {0, 0, 0, 4, 0xff, 0xff, 0xff, 0xff};
    int i;

    wire_rx_reset(&rx);
    expect(wire_feed(&rx, zero, 4, &out) == -1, "zero length");
    wire_rx_reset(&rx);
    expect(wire_feed(&rx, big, 4, &out) == -1, "oversize");
    wire_rx_reset(&rx);
    expect(wire_feed(&rx, garbage, 8, &out) == -1, "garbage");

    for (i = 0; i < 64; i++) {
        uint8_t blob[8];
        int k;
        blob[0] = 0;
        blob[1] = 0;
        blob[2] = 0;
        blob[3] = 4;
        for (k = 0; k < 4; k++) { blob[4 + k] = (uint8_t)(i * 17 + k); }
        wire_rx_reset(&rx);
        (void)wire_feed(&rx, blob, 8, &out);
    }
}

void run_wire_tests(void)
{
    test_roundtrip_and_split();
    test_reject();
    if (g_fail) {
        fprintf(stderr, "wire tests failed\n");
    } else {
        printf("wire tests passed\n");
    }
}
