#ifndef RX_REORDER_H_
#define RX_REORDER_H_

/*
 * Receive reorder buffer: holds RTP packets by sequence number for a bounded time and
 * releases them in order. A gap that stays open for `bound_ms` is declared lost and the
 * buffer moves on to the next packet it holds.
 *
 * A pure function over packets and time: the caller passes the clock in, and no socket,
 * thread or log is touched. Packets are copied in and handed back by pop.
 */

#include <stddef.h>
#include <stdint.h>

#define RX_REORDER_SLOTS 512 /* window in sequence numbers; a packet beyond it resyncs the buffer */
#define RX_REORDER_MAX_PKT 1500

typedef struct {
  uint8_t* data; /* NULL: empty slot */
  uint16_t len;
  uint16_t seq;
  uint64_t arrival_ms;
} RxReorderSlot;

typedef struct {
  RxReorderSlot slot[RX_REORDER_SLOTS];
  uint8_t out[RX_REORDER_MAX_PKT]; /* the packet most recently released */
  uint16_t next_seq;               /* the next sequence number to release */
  int started;
  uint32_t bound_ms;
  uint32_t held;
  uint64_t gap_since_ms; /* when the gap at next_seq opened; valid while one is open */
  int gap_open;
  uint32_t lost_total; /* sequence numbers declared lost */
  uint32_t resyncs;
} RxReorder;

typedef enum {
  RX_REORDER_STORED = 0,
  RX_REORDER_DUPLICATE,
  RX_REORDER_LATE,    /* behind the release point: already released or declared lost */
  RX_REORDER_RESYNC,  /* too far ahead for the window; held packets dropped, restarted here */
  RX_REORDER_INVALID, /* oversized, or out of memory */
} RxReorderPush;

typedef struct {
  const uint8_t* data; /* valid until the next pop or deinit */
  size_t len;
  uint16_t seq;
  uint32_t lost_before; /* sequence numbers declared lost immediately before this packet */
} RxReorderPacket;

void rx_reorder_init(RxReorder* r, uint32_t bound_ms);
void rx_reorder_deinit(RxReorder* r);

RxReorderPush rx_reorder_push(RxReorder* r, uint16_t seq, const uint8_t* pkt, size_t len, uint64_t now_ms);

/* Release the next packet if it is in order, or if the gap before the next held packet
 * has been open for the bound (then lost_before says how many were skipped). Call
 * repeatedly until it returns 0. */
int rx_reorder_pop(RxReorder* r, uint64_t now_ms, RxReorderPacket* out);

/* The sequence numbers missing between the release point and the highest packet held,
 * whose gap has been open at least `min_age_ms`. Returns how many were written (<= max). */
size_t rx_reorder_missing(const RxReorder* r, uint64_t now_ms, uint32_t min_age_ms, uint16_t* seqs, size_t max);

#endif  // RX_REORDER_H_
