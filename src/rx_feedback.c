#include "rx_feedback.h"

#include <stdlib.h>
#include <string.h>

#include "twcc.h"

static void put16(uint8_t* p, uint16_t v) {
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)v;
}
static void put32(uint8_t* p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

/* ── NACK ── */

void rx_nack_init(RxNack* n) { memset(n, 0, sizeof(*n)); }

static int nack_seen(const RxNack* n, uint32_t ext) {
  unsigned i = ext % RX_NACK_HISTORY;
  return ((n->used[i / 8] >> (i % 8)) & 1) && n->tag[i] == ext;
}

static void nack_mark(RxNack* n, uint32_t ext) {
  unsigned i = ext % RX_NACK_HISTORY;
  n->used[i / 8] |= (uint8_t)(1u << (i % 8));
  n->tag[i] = ext;
}

size_t rx_nack_build(RxNack* n, uint32_t sender_ssrc, uint32_t media_ssrc, const uint32_t* missing,
                     size_t count, uint8_t* out, size_t cap) {
  if (cap < 16) return 0;
  size_t fci = 0;
  size_t i = 0;
  size_t max_fci = (cap - 12) / 4;
  while (i < count && fci < max_fci) {
    if (nack_seen(n, missing[i])) {
      i++;
      continue;
    }
    uint32_t pid = missing[i];
    uint16_t blp = 0;
    nack_mark(n, pid);
    n->sent_total++;
    i++;
    /* Fold later sequence numbers within pid+1..pid+16 into the bitmask. */
    for (size_t j = i; j < count; j++) {
      uint32_t d = missing[j] - pid;
      if (d > 16) break; /* ascending: nothing further fits */
      if (d >= 1 && !nack_seen(n, missing[j])) {
        blp |= (uint16_t)(1u << (d - 1));
        nack_mark(n, missing[j]);
        n->sent_total++;
      }
    }
    put16(out + 12 + 4 * fci, (uint16_t)pid);
    put16(out + 14 + 4 * fci, blp);
    fci++;
  }
  if (fci == 0) return 0;
  out[0] = 0x80 | 1; /* V=2 P=0 FMT=1 */
  out[1] = 205;      /* RTPFB */
  put16(out + 2, (uint16_t)(2 + fci));
  put32(out + 4, sender_ssrc);
  put32(out + 8, media_ssrc);
  return 12 + 4 * fci;
}

/* ── PLI ── */

void rx_pli_init(RxPli* p, uint32_t min_interval_ms) {
  memset(p, 0, sizeof(*p));
  p->min_interval_ms = min_interval_ms;
}

void rx_pli_on_unrepaired_gap(RxPli* p) { p->wanted = 1; }
void rx_pli_on_keyframe(RxPli* p) { p->wanted = 0; }

int rx_pli_due(RxPli* p, uint64_t now_ms) {
  if (!p->wanted) return 0;
  if (p->sent_once && now_ms - p->last_sent_ms < p->min_interval_ms) return 0;
  p->sent_once = 1;
  p->last_sent_ms = now_ms;
  p->sent_total++;
  return 1;
}

size_t rx_pli_build(uint32_t sender_ssrc, uint32_t media_ssrc, uint8_t* out, size_t cap) {
  if (cap < 12) return 0;
  out[0] = 0x80 | 1; /* V=2 P=0 FMT=1 */
  out[1] = 206;      /* PSFB */
  put16(out + 2, 2);
  put32(out + 4, sender_ssrc);
  put32(out + 8, media_ssrc);
  return 12;
}

/* ── Receiver reports ── */

void rx_stats_init(RxStats* s, uint32_t clock_hz) {
  memset(s, 0, sizeof(*s));
  s->clock_hz = clock_hz;
}

void rx_stats_on_packet(RxStats* s, uint16_t seq, uint32_t rtp_ts, uint64_t arrival_ms) {
  if (!s->started) {
    s->started = 1;
    s->base_seq = seq;
    s->max_seq = seq;
  } else {
    uint16_t delta = (uint16_t)(seq - s->max_seq);
    if (delta < 0x8000) {
      if (seq < s->max_seq) s->cycles += 1u << 16;
      s->max_seq = seq;
    }
  }
  s->received++;

  /* Interarrival jitter, RFC 3550 A.8: the transit difference of consecutive packets, taken
   * modulo 2^32 so an RTP timestamp wrap is a small step, not a huge one. */
  uint32_t arrival = (uint32_t)(arrival_ms * s->clock_hz / 1000);
  if (s->have_prev) {
    int32_t d = (int32_t)((arrival - s->prev_arrival) - (rtp_ts - s->prev_ts));
    uint32_t ad = d < 0 ? (uint32_t)(-(int64_t)d) : (uint32_t)d;
    s->jitter = s->jitter + ad - ((s->jitter + 8) >> 4);
  }
  s->prev_arrival = arrival;
  s->prev_ts = rtp_ts;
  s->have_prev = 1;
}

void rx_stats_on_sender_report(RxStats* s, uint32_t ntp_hi, uint32_t ntp_lo, uint64_t now_ms) {
  s->last_sr_mid = (ntp_hi << 16) | (ntp_lo >> 16);
  s->have_sr = 1;
  s->last_sr_ms = now_ms;
}

int rx_rr_due(const RxStats* s, uint64_t now_ms, uint32_t interval_ms) {
  if (!s->started) return 0;
  if (!s->sent_rr) return 1;
  return now_ms - s->last_rr_ms >= interval_ms;
}

size_t rx_rr_build(RxStats* s, uint32_t sender_ssrc, uint32_t media_ssrc, uint64_t now_ms, uint8_t* out,
                   size_t cap) {
  if (!s->started || cap < 32) return 0;
  uint32_t ext_max = s->cycles + s->max_seq;
  uint32_t expected = ext_max - s->base_seq + 1;
  int32_t lost = (int32_t)expected - (int32_t)s->received;
  uint32_t expected_interval = expected - s->expected_prior;
  uint32_t received_interval = s->received - s->received_prior;
  s->expected_prior = expected;
  s->received_prior = s->received;
  int32_t lost_interval = (int32_t)expected_interval - (int32_t)received_interval;
  uint8_t fraction = 0;
  if (expected_interval != 0 && lost_interval > 0) fraction = (uint8_t)(((uint32_t)lost_interval << 8) / expected_interval);
  if (lost > 0x7FFFFF) lost = 0x7FFFFF;
  if (lost < -0x800000) lost = -0x800000;

  uint32_t dlsr = 0;
  if (s->have_sr) dlsr = (uint32_t)(((now_ms - s->last_sr_ms) * 65536) / 1000);

  out[0] = 0x80 | 1; /* V=2 P=0 RC=1 */
  out[1] = 201;      /* RR */
  put16(out + 2, 7);
  put32(out + 4, sender_ssrc);
  put32(out + 8, media_ssrc);
  put32(out + 12, ((uint32_t)fraction << 24) | ((uint32_t)lost & 0xFFFFFF));
  put32(out + 16, ext_max);
  put32(out + 20, s->jitter >> 4);
  put32(out + 24, s->last_sr_mid);
  put32(out + 28, dlsr);
  s->last_rr_ms = now_ms;
  s->sent_rr = 1;
  return 32;
}

/* ── Transport-wide feedback ── */

void rx_twcc_init(RxTwcc* t) { memset(t, 0, sizeof(*t)); }

static int twcc_have(const RxTwcc* t, uint16_t seq) {
  unsigned i = seq % RX_TWCC_WINDOW;
  return ((t->have[i / 8] >> (i % 8)) & 1) && t->tag[i] == seq;
}

static void twcc_resync(RxTwcc* t, uint16_t seq) {
  memset(t->have, 0, sizeof(t->have));
  t->next_report = seq;
  t->highest = seq;
}

void rx_twcc_on_packet(RxTwcc* t, uint16_t seq, int64_t arrival_us) {
  if (!t->started) {
    t->started = 1;
    twcc_resync(t, seq);
  } else {
    uint16_t ahead = (uint16_t)(seq - t->next_report);
    uint16_t behind = (uint16_t)(t->next_report - seq);
    if (ahead < 0x8000) {
      if (ahead >= RX_TWCC_WINDOW) twcc_resync(t, seq); /* a jump past the window: what was pending is abandoned */
    } else if (behind > RX_TWCC_WINDOW) {
      twcc_resync(t, seq); /* a restart far behind the reports */
    } else {
      return; /* a straggler behind its report: lost */
    }
    if ((uint16_t)(seq - t->highest) < 0x8000) t->highest = seq;
  }
  unsigned i = seq % RX_TWCC_WINDOW;
  t->have[i / 8] |= (uint8_t)(1u << (i % 8));
  t->tag[i] = seq;
  t->arrival_us[i] = arrival_us;
}

int rx_twcc_pending(const RxTwcc* t) {
  return t->started && (uint16_t)(t->highest - t->next_report) < 0x8000 && twcc_have(t, t->highest) &&
         (uint16_t)(t->highest - t->next_report) < RX_TWCC_WINDOW;
}

/* One feedback for the first `count` pending sequence numbers; 0 when it does not fit `cap`. */
static size_t twcc_build_count(RxTwcc* t, uint32_t sender_ssrc, uint32_t media_ssrc, size_t count, uint8_t* out,
                               size_t cap) {
  twcc_status* results = (twcc_status*)calloc(count, sizeof(*results));
  if (!results) return 0;
  /* The reference time is the first received arrival in 64 ms units; deltas are in 250 us ticks
   * from the previous received packet (the first from the reference time). */
  int64_t first_us = 0;
  for (size_t k = 0; k < count; k++) {
    uint16_t seq = (uint16_t)(t->next_report + k);
    if (twcc_have(t, seq)) {
      first_us = t->arrival_us[seq % RX_TWCC_WINDOW];
      break;
    }
  }
  int64_t ref_ticks64 = first_us / TWCC_REF_TICK_US;
  int64_t prev_tick = ref_ticks64 * (TWCC_REF_TICK_US / TWCC_DELTA_TICK_US);
  for (size_t k = 0; k < count; k++) {
    uint16_t seq = (uint16_t)(t->next_report + k);
    results[k].seq = seq;
    if (!twcc_have(t, seq)) continue;
    int64_t tick = t->arrival_us[seq % RX_TWCC_WINDOW] / TWCC_DELTA_TICK_US;
    int64_t d = tick - prev_tick;
    if (d > 32767) d = 32767;
    if (d < -32768) d = -32768;
    results[k].received = 1;
    results[k].recv_delta_us = (int32_t)(d * TWCC_DELTA_TICK_US);
    prev_tick += d;
  }
  twcc_feedback fb;
  memset(&fb, 0, sizeof(fb));
  fb.sender_ssrc = sender_ssrc;
  fb.media_ssrc = media_ssrc;
  fb.base_seq = t->next_report;
  fb.ref_time = (uint32_t)(ref_ticks64 & 0xFFFFFF);
  fb.fb_count = t->fb_count;
  fb.count = count;
  fb.results = results;
  int n = twcc_encode(&fb, out, cap);
  free(results);
  return n > 0 ? (size_t)n : 0;
}

size_t rx_twcc_build(RxTwcc* t, uint32_t sender_ssrc, uint32_t media_ssrc, uint8_t* out, size_t cap) {
  if (!rx_twcc_pending(t)) return 0;
  size_t count = (size_t)(uint16_t)(t->highest - t->next_report) + 1;
  /* A report that does not fit `cap` is halved until it does: the rest stays pending for the next
   * call, so a burst never wedges the feedback. */
  size_t n = 0;
  while (count > 0 && (n = twcc_build_count(t, sender_ssrc, media_ssrc, count, out, cap)) == 0) count /= 2;
  if (n == 0) return 0; /* `cap` cannot hold even one packet's status */
  for (size_t k = 0; k < count; k++) {
    unsigned i = (uint16_t)(t->next_report + k) % RX_TWCC_WINDOW;
    t->have[i / 8] &= (uint8_t)~(1u << (i % 8));
  }
  t->next_report = (uint16_t)(t->next_report + count);
  t->fb_count++;
  t->reported_total += (uint32_t)count;
  return n;
}
