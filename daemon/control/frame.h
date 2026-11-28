#ifndef PWN4CD_CONTROL_FRAME_H
#define PWN4CD_CONTROL_FRAME_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "control.pb.h"

#define WIRE_FRAME_MAX 16384u

typedef struct {
    uint8_t buf[4u + WIRE_FRAME_MAX];
    size_t  len;
} wire_rx_t;

void wire_rx_reset(wire_rx_t *rx);

/* Bytes still required to finish the header or the current body.
 * length_ok is false when the 4-byte length is 0 or greater than
 * WIRE_FRAME_MAX. need == 0 and length_ok means a frame is complete. */
size_t wire_need(const wire_rx_t *rx, bool *length_ok);

/* 1 = *out is one frame. 0 = need more bytes. -1 = reject the peer.
 * A non-zero chunk is appended first. Passing chunk NULL and n 0 only
 * tries to extract. */
int wire_feed(wire_rx_t *rx, const uint8_t *chunk, size_t n,
              pwn4c_v1_Frame *out);

/* Writes the 4-byte length and the payload. -1 if it does not fit. */
int wire_encode(const pwn4c_v1_Frame *frame, uint8_t *dst, size_t cap,
                size_t *out_len);

#endif
