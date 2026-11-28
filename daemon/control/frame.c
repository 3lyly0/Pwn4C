#include "frame.h"

#include <string.h>
#include "pb_encode.h"
#include "pb_decode.h"

void wire_rx_reset(wire_rx_t *rx)
{
    if (rx) { rx->len = 0; }
}

static uint32_t wire_load_be(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void wire_store_be(uint8_t *p, uint32_t n)
{
    p[0] = (uint8_t)(n >> 24);
    p[1] = (uint8_t)(n >> 16);
    p[2] = (uint8_t)(n >> 8);
    p[3] = (uint8_t)n;
}

int wire_encode(const pwn4c_v1_Frame *frame, uint8_t *dst, size_t cap,
                size_t *out_len)
{
    pb_ostream_t stream;
    size_t n;

    if (!frame || !dst || cap < 5u) { return -1; }
    stream = pb_ostream_from_buffer(dst + 4, cap - 4u);
    if (!pb_encode(&stream, pwn4c_v1_Frame_fields, frame)) { return -1; }
    n = stream.bytes_written;
    if (n == 0 || n > WIRE_FRAME_MAX) { return -1; }
    wire_store_be(dst, (uint32_t)n);
    if (out_len) { *out_len = 4u + n; }
    return 0;
}

/* Bytes still required to finish the header or the current body.
 * 0 means a frame is already complete, or the length is illegal.
 * wire_length_ok is false in the illegal case. */
size_t wire_need(const wire_rx_t *rx, bool *length_ok)
{
    uint32_t body;

    if (length_ok) { *length_ok = true; }
    if (!rx || rx->len < 4u) { return rx ? 4u - rx->len : 0; }
    body = wire_load_be(rx->buf);
    if (body == 0 || body > WIRE_FRAME_MAX) {
        if (length_ok) { *length_ok = false; }
        return 0;
    }
    if (rx->len >= 4u + body) { return 0; }
    return (4u + body) - rx->len;
}

int wire_feed(wire_rx_t *rx, const uint8_t *chunk, size_t n,
              pwn4c_v1_Frame *out)
{
    uint32_t body;
    pb_istream_t stream;

    if (!rx || !out) { return -1; }
    if (n > 0 && !chunk) { return -1; }
    if (n > 0) {
        if (rx->len + n > sizeof(rx->buf)) { return -1; }
        memcpy(rx->buf + rx->len, chunk, n);
        rx->len += n;
    }
    if (rx->len < 4u) { return 0; }
    body = wire_load_be(rx->buf);
    if (body == 0 || body > WIRE_FRAME_MAX) { return -1; }
    if (rx->len < 4u + body) { return 0; }

    *out = (pwn4c_v1_Frame)pwn4c_v1_Frame_init_zero;
    stream = pb_istream_from_buffer(rx->buf + 4, body);
    if (!pb_decode(&stream, pwn4c_v1_Frame_fields, out)) { return -1; }
    memmove(rx->buf, rx->buf + 4u + body, rx->len - (4u + body));
    rx->len -= 4u + body;
    return 1;
}
