#include "rx_reorder.h"

#include <stdlib.h>
#include <string.h>

static RxReorderSlot* slot_for(RxReorder* r, uint16_t seq) { return &r->slot[seq % RX_REORDER_SLOTS]; }

static void clear_all(RxReorder* r) {
  for (int i = 0; i < RX_REORDER_SLOTS; i++) {
    free(r->slot[i].data);
    r->slot[i].data = NULL;
  }
  r->held = 0;
  r->gap_open = 0;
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
  }
  uint16_t dist = (uint16_t)(seq - r->next_seq);
  if (dist >= 0x8000) return RX_REORDER_LATE;

  RxReorderPush result = RX_REORDER_STORED;
  if (dist >= RX_REORDER_SLOTS) {
    clear_all(r);
    r->next_seq = seq;
    r->resyncs++;
    result = RX_REORDER_RESYNC;
  }
  RxReorderSlot* s = slot_for(r, seq);
  if (s->data) return RX_REORDER_DUPLICATE; /* a held packet of this seq, or one a window behind (cannot happen: window-checked) */
  s->data = (uint8_t*)malloc(len);
  if (!s->data) return RX_REORDER_INVALID;
  memcpy(s->data, pkt, len);
  s->len = (uint16_t)len;
  s->seq = seq;
  s->arrival_ms = now_ms;
  r->held++;
  /* A gap opens when a packet beyond next_seq arrives and next_seq itself is absent. */
  if (!r->gap_open && !slot_for(r, r->next_seq)->data) {
    r->gap_open = 1;
    r->gap_since_ms = now_ms;
  }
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
  /* The gap, if any, is closed or skipped; a new one opens only when the next packet is
   * missing while later ones are held. */
  r->gap_open = 0;
}

int rx_reorder_pop(RxReorder* r, uint64_t now_ms, RxReorderPacket* out) {
  if (r->held == 0) {
    r->gap_open = 0;
    return 0;
  }
  RxReorderSlot* s = slot_for(r, r->next_seq);
  if (s->data && s->seq == r->next_seq) {
    release(r, s, 0, out);
    if (r->held > 0 && !slot_for(r, r->next_seq)->data) {
      r->gap_open = 1;
      r->gap_since_ms = now_ms;
    }
    return 1;
  }
  if (!r->gap_open) {
    r->gap_open = 1;
    r->gap_since_ms = now_ms;
  }
  if (now_ms - r->gap_since_ms < r->bound_ms) return 0;

  /* The bound has passed: skip to the nearest held packet. */
  for (uint16_t d = 1; d < RX_REORDER_SLOTS; d++) {
    uint16_t seq = (uint16_t)(r->next_seq + d);
    RxReorderSlot* n = slot_for(r, seq);
    if (n->data && n->seq == seq) {
      r->lost_total += d;
      release(r, n, d, out);
      if (r->held > 0 && !slot_for(r, r->next_seq)->data) {
        r->gap_open = 1;
        r->gap_since_ms = now_ms;
      }
      return 1;
    }
  }
  return 0;
}

size_t rx_reorder_missing(const RxReorder* r, uint64_t now_ms, uint32_t min_age_ms, uint16_t* seqs, size_t max) {
  if (r->held == 0 || !r->gap_open || now_ms - r->gap_since_ms < min_age_ms) return 0;
  /* Highest held distance ahead of next_seq. */
  uint16_t top = 0;
  for (uint16_t d = 1; d < RX_REORDER_SLOTS; d++) {
    const RxReorderSlot* n = &r->slot[(uint16_t)(r->next_seq + d) % RX_REORDER_SLOTS];
    if (n->data && n->seq == (uint16_t)(r->next_seq + d)) top = d;
  }
  size_t n_out = 0;
  for (uint16_t d = 0; d < top && n_out < max; d++) {
    uint16_t seq = (uint16_t)(r->next_seq + d);
    const RxReorderSlot* n = &r->slot[seq % RX_REORDER_SLOTS];
    if (!(n->data && n->seq == seq)) seqs[n_out++] = seq;
  }
  return n_out;
}
