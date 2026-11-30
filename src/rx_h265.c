#include "rx_h265.h"

#include <stdlib.h>
#include <string.h>

#define NAL_HDR 2
#define NAL_AP 48
#define NAL_FU 49
#define RTP_FIXED 12

static const uint8_t k_start_code[4] = {0, 0, 0, 1};

int rx_h265_init(RxH265* d, size_t cap) {
  memset(d, 0, sizeof(*d));
  d->buf = (uint8_t*)malloc(cap);
  if (!d->buf) return -1;
  d->cap = cap;
  return 0;
}

void rx_h265_deinit(RxH265* d) {
  free(d->buf);
  memset(d, 0, sizeof(*d));
}

static void drop_au(RxH265* d) {
  if (d->have_au) d->dropped_aus++;
  d->have_au = 0;
  d->len = 0;
  d->fu_open = 0;
  d->broken = 0;
  d->key = 0;
}

void rx_h265_reset(RxH265* d) {
  drop_au(d);
  d->have_seq = 0;
}

/* Payload span past CSRCs, a header extension and padding. */
static int payload_span(const uint8_t* b, size_t size, size_t* off, size_t* len) {
  if (size < RTP_FIXED || (b[0] >> 6) != 2) return 0;
  size_t o = RTP_FIXED + 4u * (b[0] & 0x0F);
  if (b[0] & 0x10) {
    if (size < o + 4) return 0;
    o += 4 + 4u * (((size_t)b[o + 2] << 8) | b[o + 3]);
  }
  size_t end = size;
  if (b[0] & 0x20) {
    size_t pad = b[size - 1];
    if (pad == 0 || pad > end) return 0;
    end -= pad;
  }
  if (o > end) return 0;
  *off = o;
  *len = end - o;
  return 1;
}

static int append(RxH265* d, const uint8_t* p, size_t n) {
  if (d->len + n > d->cap) return 0;
  memcpy(d->buf + d->len, p, n);
  d->len += n;
  return 1;
}

static void note_nal(RxH265* d, uint8_t hdr0) {
  int t = (hdr0 >> 1) & 0x3F;
  if (t >= 16 && t <= 21) d->key = 1;
}

/* Append a whole NAL (start code + bytes). 0 on overflow. */
static int add_nal(RxH265* d, const uint8_t* nal, size_t n) {
  if (n < NAL_HDR) return 0;
  if (!append(d, k_start_code, 4) || !append(d, nal, n)) return 0;
  note_nal(d, nal[0]);
  return 1;
}

int rx_h265_push(RxH265* d, const uint8_t* rtp, size_t size, RxH265Au* out) {
  size_t off, plen;
  if (!payload_span(rtp, size, &off, &plen)) return -1;

  uint16_t seq = (uint16_t)(((uint16_t)rtp[2] << 8) | rtp[3]);
  uint32_t ts = ((uint32_t)rtp[4] << 24) | ((uint32_t)rtp[5] << 16) | ((uint32_t)rtp[6] << 8) | rtp[7];
  int marker = rtp[1] >> 7;
  const uint8_t* p = rtp + off;

  int gap = d->have_seq && seq != (uint16_t)(d->last_seq + 1);
  d->last_seq = seq;
  d->have_seq = 1;

  /* A new timestamp before the marker: the previous access unit never finished. */
  if (d->have_au && ts != d->ts) drop_au(d);
  if (!d->have_au) {
    d->have_au = 1;
    d->ts = ts;
    d->len = 0;
    d->fu_open = 0;
    d->broken = 0;
    d->key = 0;
  }
  if (gap) {
    d->broken = 1;
    d->fu_open = 0;
  }

  if (plen >= NAL_HDR && !d->broken) {
    int type = (p[0] >> 1) & 0x3F;
    if (type == NAL_AP) {
      size_t o = NAL_HDR;
      if (d->fu_open) d->broken = 1;
      while (!d->broken && o < plen) {
        if (o + 2 > plen) { d->broken = 1; break; }
        size_t sz = ((size_t)p[o] << 8) | p[o + 1];
        o += 2;
        if (sz < NAL_HDR || o + sz > plen || !add_nal(d, p + o, sz)) d->broken = 1;
        o += sz;
      }
    } else if (type == NAL_FU) {
      if (plen < NAL_HDR + 1) {
        d->broken = 1;
      } else {
        uint8_t fh = p[2];
        int s = fh >> 7, e = (fh >> 6) & 1;
        uint8_t hdr0 = (uint8_t)((p[0] & 0x81) | ((fh & 0x3F) << 1));
        if (s) {
          if (d->fu_open) d->broken = 1;
          else if (!append(d, k_start_code, 4) || !append(d, &hdr0, 1) || !append(d, &p[1], 1))
            d->broken = 1;
          else {
            note_nal(d, hdr0);
            d->fu_open = 1;
          }
        } else if (!d->fu_open) {
          d->broken = 1; /* a continuation whose start was lost */
        }
        if (!d->broken && !append(d, p + 3, plen - 3)) d->broken = 1;
        if (!d->broken && e) d->fu_open = 0;
      }
    } else if (type != 50 && type != 51) { /* 50 PACI, 51 reserved: not produced; drop */
      if (d->fu_open || !add_nal(d, p, plen)) d->broken = 1;
    } else {
      d->broken = 1;
    }
  } else {
    d->broken = 1;
  }

  if (!marker) return 0;
  if (d->broken || d->fu_open || d->len == 0) {
    drop_au(d);
    return 0;
  }
  out->data = d->buf;
  out->len = d->len;
  out->rtp_ts = d->ts;
  out->is_key = d->key;
  d->have_au = 0; /* buf stays valid until the next push; len reset on next start */
  d->broken = 0;
  d->key = 0;
  return 1;
}
