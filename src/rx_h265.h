#ifndef RX_H265_H_
#define RX_H265_H_

/*
 * H.265 RTP depacketizer (RFC 7798): single NAL unit, Aggregation Packet (type 48)
 * and Fragmentation Unit (type 49) payloads, assembled into one Annex-B access unit
 * (4-byte start code before every NAL) per RTP timestamp.
 *
 * A pure function over packets: no sockets, threads, clock or logging. Packets are
 * fed in sequence order (the reorder buffer's job); a sequence gap inside an access
 * unit, a timestamp change before the marker, a declared loss or a malformed payload
 * discards that access unit whole, so a truncated picture is never emitted. The access
 * unit after a dropped one starts clean.
 */

#include <stddef.h>
#include <stdint.h>

typedef struct {
  const uint8_t* data; /* Annex-B bytes; valid until the next rx_h265_push/reset/deinit */
  size_t len;
  uint32_t rtp_ts;
  int is_key; /* holds an IRAP NAL (types 16..21) */
} RxH265Au;

typedef struct {
  uint8_t* buf;
  size_t cap;
  size_t len;
  uint32_t ts;
  uint16_t last_seq;
  int have_au;   /* an access unit is being assembled */
  int have_seq;  /* last_seq is meaningful */
  int fu_open;   /* a fragmented NAL is mid-flight */
  int broken;    /* the current access unit lost data; it is dropped at its end */
  int damaged;   /* a loss was declared: the next access unit to its marker is dropped */
  int key;
  uint32_t dropped_aus; /* access units discarded as incomplete or malformed */
} RxH265;

/* `cap` bounds one access unit; a larger one is dropped, never truncated. 0 on success. */
int rx_h265_init(RxH265* d, size_t cap);
void rx_h265_deinit(RxH265* d);

/* Packets were declared lost: the access unit in flight, or the one the lost packets belonged
 * to, is dropped whole at its marker. */
void rx_h265_discontinuity(RxH265* d);

/* Feed one RTP packet (header included). Returns 1 and fills *out when this packet
 * completes an access unit, 0 when more packets are needed or the access unit was
 * dropped, -1 on a packet too short to be RTP. */
int rx_h265_push(RxH265* d, const uint8_t* rtp, size_t size, RxH265Au* out);

#endif  // RX_H265_H_
