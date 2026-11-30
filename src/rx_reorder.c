#include "rx_reorder.h"

#include <stdlib.h>
#include <string.h>

static RxReorderSlot* slot_for(RxReorder* r, uint16_t seq) { return &r->slot[seq % RX_REORDER_SLOTS]; }

static const RxReorderSlot* held_at(const RxReorder* r, uint16_t seq) {
  const RxReorderSlot* s = &r->slot[seq % RX_REORDER_SLOTS];
  return (s->data && s->seq == seq) ? s : NULL;
}

static void clear_all(RxReorder* r) {
  for (int i = 0; i < RX_REORDER_SLOTS; i++) {
    free(r->slot[i].data);
    r->slot[i].data = NULL;
  }
  r->held = 0;
}

void rx_reorder_init(RxReorder* r, uint32_t bound_ms) {
  memset(r, 0, sizeof(*r));
  r->bound_ms = bound_ms;
}

void rx_reorder_deinit(RxReorder* r) { clear_all(r); }

RxReorderPush rx_reorder_push(RxReorder* r, uint16_t seq, const uint8_t* pkt, size_t len, uint64_t now_ms) {
  if (len == 0 || len > RX_REORDER_MAX_PKT) return RX_REORDER_INVALID;
  if (!r->started) {
    r->started = 1;
    r->next_seq = seq;
    r->next_ext = seq; /* the low 16 bits of an extended number are the wire sequence number */
  }
  uint16_t dist = (uint16_t)(seq - r->next_seq);
  if (dist >= 0x8000) return RX_REORDER_LATE;

  RxReorderPush result = RX_REORDER_STORED;
  if (dist >= RX_REORDER_SLOTS) {
    r->lost_total += dist; /* the held packets and the gap to the new head */
    clear_all(r);
    r->next_seq = seq;
    r->next_ext += dist;
    r->resyncs++;
    result = RX_REORDER_RESYNC;
  }
  RxReorderSlot* s = slot_for(r, seq);
  if (s->data) return RX_REORDER_DUPLICATE;
  s->data = (uint8_t*)malloc(len);
  if (!s->data) return RX_REORDER_INVALID;
  memcpy(s->data, pkt, len);
  s->len = (uint16_t)len;
  s->seq = seq;
  s->arrival_ms = now_ms;
  r->held++;
  return result;
}

static void release(RxReorder* r, RxReorderSlot* s, uint32_t lost, RxReorderPacket* out) {
  memcpy(r->out, s->data, s->len);
  out->data = r->out;
  out->len = s->len;
  out->seq = s->seq;
  out->lost_before = lost;
  free(s->data);
  s->data = NULL;
  r->held--;
  r->next_seq = (uint16_t)(s->seq + 1);
  r->next_ext += lost + 1;
}

int rx_reorder_pop(RxReorder* r, uint64_t now_ms, RxReorderPacket* out) {
  if (r->held == 0) return 0;
  RxReorderSlot* s = slot_for(r, r->next_seq);
  if (s->data && s->seq == r->next_seq) {
    release(r, s, 0, out);
    return 1;
  }
  /* The oldest waiting packet's deadline drives release: once any held packet has waited the
   * bound, the gap in front of the nearest held packet is declared lost and that packet leaves;
   * the next call advances again while the oldest is still expired. A gap behind a packet never
   * restarts its clock. */
  uint64_t oldest = UINT64_MAX;
  for (int i = 0; i < RX_REORDER_SLOTS; i++)
    if (r->slot[i].data && r->slot[i].arrival_ms < oldest) oldest = r->slot[i].arrival_ms;
  if (now_ms - oldest < r->bound_ms) return 0;
  for (uint16_t d = 1; d < RX_REORDER_SLOTS; d++) {
    uint16_t seq = (uint16_t)(r->next_seq + d);
    RxReorderSlot* n = slot_for(r, seq);
    if (!(n->data && n->seq == seq)) continue;
    r->lost_total += d;
    release(r, n, d, out);
    return 1;
  }
  return 0;
}

size_t rx_reorder_missing(const RxReorder* r, uint64_t now_ms, uint32_t min_age_ms, uint32_t* ext_seqs,
                          size_t max) {
  if (r->held == 0) return 0;
  uint16_t top = 0;
  for (uint16_t d = 1; d < RX_REORDER_SLOTS; d++)
    if (held_at(r, (uint16_t)(r->next_seq + d))) top = d;
  /* Walk down from the highest held packet, carrying the arrival of the nearest held packet
   * above each hole: a hole is reported once that packet has waited min_age_ms. */
  uint16_t holes[RX_REORDER_SLOTS];
  size_t n_holes = 0;
  uint64_t above_arrival = 0;
  for (int d = top; d >= 0; d--) {
    const RxReorderSlot* h = held_at(r, (uint16_t)(r->next_seq + d));
    if (h) {
      above_arrival = h->arrival_ms;
    } else if (now_ms - above_arrival >= min_age_ms) {
      holes[n_holes++] = (uint16_t)d;
    }
  }
  size_t n_out = 0;
  for (size_t i = n_holes; i > 0 && n_out < max; i--) ext_seqs[n_out++] = r->next_ext + holes[i - 1];
  return n_out;
}
