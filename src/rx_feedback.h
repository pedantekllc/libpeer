#ifndef RX_FEEDBACK_H_
#define RX_FEEDBACK_H_

/*
 * The RTCP a receiver sends back: Generic NACK (RFC 4585 6.2.1), PLI (RFC 4585 6.3.1)
 * and Receiver Reports (RFC 3550 6.4.2), with the state that decides when each goes.
 *
 * Pure functions over packets and time: every builder writes a plain RTCP packet into a
 * caller buffer (the caller SRTCP-protects and sends it), and the caller passes the clock.
 */

#include <stddef.h>
#include <stdint.h>

/* ── NACK ─────────────────────────────────────────────────────────────────── */

#define RX_NACK_HISTORY 1024 /* sequence numbers remembered as already requested */

typedef struct {
  uint32_t tag[RX_NACK_HISTORY]; /* the extended seq of a slot's request; a request one 16-bit cycle old never suppresses */
  uint8_t used[RX_NACK_HISTORY / 8];
  uint32_t sent_total;           /* sequence numbers requested */
} RxNack;

void rx_nack_init(RxNack* n);

/* Build one Generic NACK for the extended sequence numbers in `missing` (ascending) that were
 * not requested before, and remember them: each extended sequence number is requested once.
 * A list longer than one packet carries is served in order across calls: what fits goes now,
 * the rest stays unrequested for the next call. Returns the packet length, or 0 when there is
 * nothing new (nothing written). */
size_t rx_nack_build(RxNack* n, uint32_t sender_ssrc, uint32_t media_ssrc, const uint32_t* missing,
                     size_t count, uint8_t* out, size_t cap);

/* ── PLI ──────────────────────────────────────────────────────────────────── */

typedef struct {
  uint32_t min_interval_ms;
  uint64_t last_sent_ms;
  int sent_once;
  int wanted; /* a loss went unrepaired and no complete random-access unit has arrived since */
  uint32_t sent_total;
} RxPli;

void rx_pli_init(RxPli* p, uint32_t min_interval_ms);

/* Data was lost for good: a gap the reorder buffer declared lost, or an access unit dropped. */
void rx_pli_on_unrepaired_gap(RxPli* p);

/* A complete random-access unit was delivered: the picture restarted, the request is moot. */
void rx_pli_on_keyframe(RxPli* p);

/* 1 when a PLI should go now (wanted and not sent within the interval); marks it sent. */
int rx_pli_due(RxPli* p, uint64_t now_ms);

/* PLI into `out` (>= 12 bytes). Returns 12. */
size_t rx_pli_build(uint32_t sender_ssrc, uint32_t media_ssrc, uint8_t* out, size_t cap);

/* ── Receiver reports ─────────────────────────────────────────────────────── */

typedef struct {
  uint32_t clock_hz;
  int started;
  uint16_t base_seq;
  uint16_t max_seq;
  uint32_t cycles; /* wraps of the 16-bit sequence number, shifted left 16 */
  uint32_t received;
  uint32_t expected_prior;
  uint32_t received_prior;
  uint32_t jitter; /* RFC 3550 A.8, in RTP clock units, scaled by 16 */
  int have_prev;
  uint32_t prev_arrival; /* arrival in RTP clock ticks, modulo 2^32 */
  uint32_t prev_ts;
  int have_sr;
  uint32_t last_sr_mid; /* middle 32 bits of the latest Sender Report's NTP time; valid while have_sr */
  uint64_t last_sr_ms;
  uint64_t last_rr_ms;
  int sent_rr;
} RxStats;

void rx_stats_init(RxStats* s, uint32_t clock_hz);
void rx_stats_on_packet(RxStats* s, uint16_t seq, uint32_t rtp_ts, uint64_t arrival_ms);
void rx_stats_on_sender_report(RxStats* s, uint32_t ntp_hi, uint32_t ntp_lo, uint64_t now_ms);

/* 1 when a report is due: `interval_ms` since the last, and a packet has been received. */
int rx_rr_due(const RxStats* s, uint64_t now_ms, uint32_t interval_ms);

/* One Receiver Report with one report block (32 bytes) into `out`; marks it sent.
 * Returns 32, or 0 when no packet has been received or `cap` is short. */
size_t rx_rr_build(RxStats* s, uint32_t sender_ssrc, uint32_t media_ssrc, uint64_t now_ms, uint8_t* out,
                   size_t cap);

/* ── Transport-wide feedback ──────────────────────────────────────────────── */

#define RX_TWCC_WINDOW 1024 /* transport sequence numbers remembered between two reports */

/* Arrival times of the packets carrying a transport-wide sequence number, reported to the
 * sender as RTPFB FMT 15 (draft-holmer-rmcat-transport-wide-cc-extensions-01). Each sequence
 * number is reported once, as received or lost; one that arrives after its report is lost. */
typedef struct {
  int started;
  uint16_t next_report; /* the first sequence number the next report describes */
  uint16_t highest;     /* the highest sequence number received */
  uint16_t tag[RX_TWCC_WINDOW];
  uint8_t have[RX_TWCC_WINDOW / 8];
  int64_t arrival_us[RX_TWCC_WINDOW];
  uint8_t fb_count;
  uint32_t reported_total;
} RxTwcc;

void rx_twcc_init(RxTwcc* t);
void rx_twcc_on_packet(RxTwcc* t, uint16_t seq, int64_t arrival_us);

/* 1 when packets are waiting to be reported. */
int rx_twcc_pending(const RxTwcc* t);

/* One feedback packet covering everything received since the last report. Returns its size,
 * or 0 when nothing is pending or `cap` is too small. */
size_t rx_twcc_build(RxTwcc* t, uint32_t sender_ssrc, uint32_t media_ssrc, uint8_t* out, size_t cap);

#endif  // RX_FEEDBACK_H_
