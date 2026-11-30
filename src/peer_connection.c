#include <arpa/inet.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "agent.h"
#include "config.h"
#include "dtls_srtp.h"
#include "pacer.h"
#include "peer_connection.h"
#include "ports.h"
#include "rtcp.h"
#include "rtcp_walk.h"
#include "send_seq.h"
#include "rtp.h"
#include "rtx_history.h"
#include "rx_feedback.h"
#include "rx_reorder.h"
#include "rtx_queue.h"
#include "rtx_stats.h"
#include "sctp.h"
#include "sdp.h"
#include "twcc.h"
#include "twcc_send.h"
#include "utils.h"

/* The state changes whether or not anyone listens: a receiver (the wall display's
 * viewer) registers no callback and reads the state by polling. */
#define STATE_CHANGED(pc, curr_state)                                     \
  do {                                                                    \
    if ((pc)->state != (curr_state)) {                                    \
      if ((pc)->oniceconnectionstatechange)                               \
        (pc)->oniceconnectionstatechange((curr_state), (pc)->config.user_data); \
      (pc)->state = (curr_state);                                         \
    }                                                                     \
  } while (0)

/* RTCP SR interval: 1 second (ms).  Shorter than the RFC 5 s default so
 * Chrome's RTP↔NTP estimator converges fast and captureTime is populated
 * within the first couple of seconds of a stream.                        */
#define RTCP_SR_INTERVAL_MS 1000

/* TEMP INSTRUMENT (pc.loop phase decomposition): a bug report captured a
 * single peer_connection_loop() iteration taking dur_ms=16497 for one
 * connected peer (see the "slow pc.loop" warn in sigshell.c, which already
 * times the loop() call as a whole but not its internals). This threshold
 * gates a one-line-per-slow-iteration breakdown of WHERE inside the
 * PEER_CONNECTION_COMPLETED case the time went (recv drain / DTLS resend /
 * RTCP-in incl. NACK-driven RTX / DTLS-read drain / RTP-in / periodic RTCP SR
 * send_mtx-wait vs. encrypt+send) — see the LOGI at the end of that case.
 * Matches sigshell.c's SLOW_PC_LOOP_THRESHOLD_MS so both logs fire together.
 * Remove once the multi-second tail is found. */
#define PC_LOOP_SLOW_MS 50

/* Forward declaration for fragment state */
typedef struct dtls_fragment_state_s dtls_fragment_state_t;

/* ── RTX retransmission machinery (RFC 4588) ──────────────────────────────── */

#define RTX_SSRC          2u     /* media is a=ssrc:1; FID-paired in the SDP  */
/* The history grows to twice the largest frame's packets (rtx_history.h): a
 * 5 MP camera's 1 MB keyframe is about 870 packets, 2048 slots, about 2.9 MB per
 * viewer. The maximum holds a 5 MB keyframe, about 11.7 MB. */
#define RTX_HISTORY_INITIAL_SLOTS 512
#define RTX_HISTORY_MAX_SLOTS     8192
/* NACKed seqs waiting for their pace: every packet the history can hold, so a
 * loss burst across a whole keyframe is queued at once. */
#define RTX_QUEUE_SLOTS   RTX_HISTORY_MAX_SLOTS


struct PeerConnection {
  PeerConfiguration config;
  PeerConnectionState state;
  PeerIceFailure ice_failure;   /* set on the transition into FAILED; see peer_connection.h */
  Agent agent;
  DtlsSrtp dtls_srtp;
  Sctp sctp;

  char sdp[CONFIG_SDP_BUFFER_SIZE];

  void (*onicecandidate)(char* sdp, void* user_data);
  void (*ongathering)(PeerGatherEvent event, const char* candidate, void* user_data);
  /* Server-reflexive/relay gathering after the offer: 1 from the moment tasks
   * are queued until DONE has been reported. gather_reported counts the local
   * candidates already delivered (the host ones ride in the SDP). */
  int gather_started;
  int gather_reported;
  void (*oniceconnectionstatechange)(PeerConnectionState state, void* user_data);
  void (*on_connected)(void* userdata);
  void (*on_transport_feedback)(const twcc_arrival* arrivals, size_t count, void* user_data);

  uint8_t temp_buf[CONFIG_MTU];
  uint8_t agent_buf[CONFIG_MTU + SRTP_MAX_TRAILER_LEN + 4]; /* a full-size packet plus its SRTP tag */
  int agent_ret;
  int b_local_description_created;

  RtpEncoder artp_encoder;
  RtpEncoder vrtp_encoder;
  RtpVideoClock video_clock; /* send_video's capture clock: never steps back (rtp.h) */
  RtpDecoder vrtp_decoder;
  RtpDecoder artp_decoder;

  uint32_t remote_assrc;
  uint32_t remote_vssrc;
  int has_remote_vssrc; /* a remote description named a video media SSRC */

  struct RxPath* rx; /* receive path state; NULL unless config.onvideoau is set */

  /* Per-connection DTLS fragment reassembly state */
  dtls_fragment_state_t* frag_state;

  /* ── Orphan / half-open peer visibility (bug-report diagnostic) ──────────
   * A peer whose DTLS handshake completed but whose SCTP association never
   * comes up (browser refreshed away mid-handshake; the datachannel INIT it
   * sent us was lost or it vanished before replying) sits here retransmitting
   * its last DTLS flight forever unless something reaps it. dtls_complete_ms
   * is the wall-clock stamp (ports_get_epoch_time — same clock as last_sr_ms
   * above) taken the moment DTLS finishes; sctp_retransmit_count counts every
   * "peer retransmitting flight post-complete" event (see PEER_CONNECTION_
   * COMPLETED below) WITHOUT adding a log line per retransmit (that would
   * reintroduce the per-iteration spam already removed elsewhere).
   * half_open_logged latches so the "stuck half-open" LOGI fires exactly ONCE
   * per peer, the first time it's been stuck >3s, so a bug report can see
   * orphans accumulating at a low, readable count across a few browser
   * refreshes instead of a flood. */
  uint32_t dtls_complete_ms;
  uint32_t sctp_retransmit_count;
  int      b_half_open_logged;   /* 0/1; matches b_local_description_created style */

  /* Gates the "Starting DTLS handshake" LOGI in PEER_CONNECTION_CONNECTED to
   * fire exactly once per handshake attempt. That case is now step-wise (see
   * dtls_srtp_handshake / DTLS_SRTP_HS_WANT) and stays CONNECTED across many
   * peer_connection_loop() ticks while a handshake is in progress, so without
   * this guard the line would repeat every tick (~75 Hz) for the whole
   * handshake instead of once. Reset to 0 on every fresh CHECKING->CONNECTED
   * transition (a new handshake attempt) below. */
  int      b_dtls_handshake_logged;

  /* ── Glass-to-glass latency: abs-capture-time + RTCP SR ───────────────── */

  /* NTP capture time of the current video frame, stashed in send_video() and
   * read by the send chokepoint for the frame's first packet.               */
  uint64_t cur_frame_capture_ntp;

  /* Last RTP timestamp seen at the send chokepoint.  A change from the
   * previous value marks the first packet of a new access unit.            */
  _Atomic uint32_t last_rtp_ts;  // also read by the probe thread

  /* RTCP SR counters — cumulative across the connection lifetime.           */
  int sr_pending_media;      /* a video packet is awaiting its send */
  uint32_t sr_pending_octets; /* payload octets of the video packet being sent, 0 when none; counted once it is not abandoned */
  uint32_t sr_packets_sent;  /* RTP packets sent for video SSRC */
  uint32_t sr_octets_sent;   /* RTP payload octets sent (wraps at 2^32) */

  /* Wall-clock ms of the last SR send (from ports_get_epoch_time()).        */
  uint32_t last_sr_ms;

  /* Round trip from receiver reports. sr_hist is touched only by the reactor
   * (it sends the SRs and walks the RRs); the sample is read by any thread. */
  rtcp_sr_history sr_hist;
  _Atomic uint32_t rtt_us;
  _Atomic int rtt_valid; /* set after rtt_us is first written */

  /* ── Send pacer (see PeerConfiguration.pacer_bps) ─────────────────────────
   * Token bucket drained at the send chokepoint. All state below is touched
   * ONLY on the send path's thread (per-lane send worker); pacer_bps itself
   * is also written by the controller thread via the setter (benign aligned-
   * word race). */
  uint32_t pacer_bps;             /* 0 = pacing disabled                      */
  pacer_shared pacer;             /* token bucket (pacer.h), shared with the RTX thread */
  peer_tx_tap_fn tx_tap;          /* test-only: receives each RTP packet instead of the wire */
  void* tx_tap_ctx;
  peer_leaving_fn leaving_fn;     /* whether the AU in hand is being replaced  */
  void* leaving_ctx;
  int au_abandoned;               /* an AU was abandoned: its remaining packets and every delta frame after it are dropped until the next keyframe */
  peer_backlog_fn backlog_fn;     /* the caller's send queue behind the AU    */
  peer_pace_service_fn pace_service_fn; /* the caller's per-connection work while the pacer waits */
  void* pace_service_ctx;
  void* backlog_ctx;
  uint64_t pace_queue_bytes;      /* unsent rest of the access unit in hand   */
  uint64_t pace_queue_start_ns;   /* when that access unit entered the pacer  */
  uint64_t pace_queue_limit_ns;   /* queue limit of the access unit in hand (send_video's argument) */

  /* ── ULPFEC/RED send state (see PeerConfiguration.fec) ────────────────────
   * All touched only on the send path (per-lane send worker). The chokepoint
   * owns the outgoing sequence space when FEC is on (media + FEC interleave
   * on one SSRC), so it re-stamps every header from out_seq. */
  uint16_t out_seq;                  /* send worker only: FEC media + repair seqs    */
  /* Sequence space of the video SSRC without FEC. Media and padding-only probe
   * packets both draw from it, under send_mtx at the transmit tail, so the seq
   * order is the wire order and no two packets share a seq. Guarded by
   * send_mtx. */
  send_seq video_seq;
  int      fec_group_cnt;            /* media packets in the open group      */
  uint16_t fec_snbase;               /* seq of the group's first packet      */
  size_t   fec_maxlen;               /* protection length = max(len - 12)    */
  uint8_t  fec_hdr_xor[2];           /* XOR: byte0&0x3F (P|X|CC), byte1 (M|PT)*/
  uint8_t  fec_ts_xor[4];            /* XOR of media timestamps              */
  uint16_t fec_len_xor;              /* XOR of media payload lengths         */
  uint8_t  fec_last_hdr[12];         /* last media fixed header (TS/SSRC src)*/
  uint8_t  fec_xor[CONFIG_MTU + 128];/* XOR of media bytes [12..]            */

  /* ── RTX retransmission state (see PeerConfiguration.rtx) ─────────────────
   * History is WRITTEN by the send path (per-lane send worker, at the
   * chokepoint) and READ by the NACK handler (reactor thread, inside
   * incoming_rtcp) — guarded by rtx_mtx. */
  rtx_history rtx_hist;              /* rtx_hist.slots NULL = off            */
  pthread_mutex_t rtx_mtx;
  uint16_t rtx_seq;                  /* RTX stream's own sequence space      */

  /* Retransmission sender. NACK handling runs on the reactor and must never
   * sleep, so it only queues the NACKed seq numbers (rtx_q, guarded by rtx_mtx)
   * and wakes this lazily started thread, which draws each packet's budget from
   * the shared pacer and sleeps outside every lock. The probe thread is the same
   * pattern. */
  rtx_queue rtx_q;                    /* guarded by rtx_mtx; one entry per seq   */
  rtx_stats rtx_st;                   /* guarded by rtx_mtx                      */
  pthread_cond_t rtx_cv;
  pthread_t rtx_thread;
  int rtx_thread_started;
  _Atomic int rtx_stop;

  /* Serialises every srtp_protect/_rtcp + agent_send on this connection.
   * libsrtp sessions are NOT thread-safe, and three threads transmit: the
   * per-lane send worker (media), the reactor (RTX retransmits + RTCP SR).
   * Unguarded concurrency here corrupts the SRTP stream state — observed as
   * a SIGSEGV on the gateway under Wi-Fi NACK storms. The pacer sleep stays
   * OUTSIDE this lock so the reactor never waits on a pace. */
  pthread_mutex_t send_mtx;

  /* ── Transport-wide congestion control (see twcc.h) ───────────────────────
   * twcc_negotiated is set by the reactor when the answer carries the
   * transport-cc extmap and rtcp-fb; twcc_ext_id is valid only then. twcc_tx
   * (sequence counter, sent-record ring, probe cluster schedule) is guarded by
   * send_mtx: every packet is stamped, tagged and recorded under it right
   * before srtp_protect. twcc_clock is reactor-only. */
  _Atomic uint8_t twcc_negotiated;
  uint8_t twcc_ext_id;
  /* Video codecs, as bits (1u << MediaCodec). video_dual: the offer carried both codecs.
   * video_negotiated: the codecs the answer kept (the offered ones until it arrives).
   * rtx_codecs: the codecs whose RTX pair the answer kept. cur_video_codec: the codec
   * the encoder packetizes now; it changes only at a keyframe, in send_video. */
  uint8_t video_dual;
  uint8_t video_negotiated;
  uint8_t rtx_codecs;
  _Atomic int cur_video_codec;
  /* Playout-delay extension (rtp.h): pd_ext_id is the answer's id for it, 0 when the
   * answer dropped it (the reactor writes it once, at the answer). pd_send and pd_bytes
   * are written by peer_connection_set_playout_delay and read at the send chokepoint,
   * both on the lane's send worker, so they need no lock. */
  _Atomic uint8_t pd_ext_id;
  uint8_t pd_send;
  uint8_t pd_bytes[3];
  twcc_sender twcc_tx;             /* ring allocated at negotiation */
  twcc_ref_clock twcc_clock;

  /* ── Probe sender (peer_connection_send_probe) ────────────────────────────
   * One lazily started thread per connection paces padding-only packets so the
   * caller (the reactor) never waits on a pace. Requests queue in twcc_tx under
   * send_mtx; probe_mtx/probe_cv only wake the thread (probe_kick). */
  pthread_mutex_t probe_mtx;
  pthread_cond_t probe_cv;
  pthread_t probe_thread;
  int probe_thread_started;
  int probe_kick;
  _Atomic int probe_stop;

  /* Selected-pair change counter; polled from one thread (the reactor). */
  peer_pair_tracker pair_tracker;

  /* Per-peer inbound tallies at the agent layer (see peer_connection_get_session_diag).
   * data = DTLS/RTP/RTCP packets (agent_recv>0); stun = STUN handled internally
   * (agent_recv==0). A wedged peer with data=0 stun=0 receives NOTHING (dead
   * browser→device path); stun>0 data=0 = the path carries STUN but not media. */
  uint32_t in_data_pkts;
  uint32_t in_stun_pkts;
  uint32_t sctp_nc_logs;   /* rate-limit counter for the "sctp not connected" flood */

  /* SR reference pair, refreshed every frame in send_video: the most recent
   * frame's ON-WIRE RTP timestamp and its capture NTP. The Sender Report uses
   * THIS pair (not an independently-sampled clock) so its RTP↔NTP mapping is in
   * the same timebase as the RTP timestamps the receiver actually sees and
   * consistent with abs-capture-time — required when the capture clock isn't
   * CLOCK_MONOTONIC (e.g. the emulator's synthetic frame clock).            */
  uint32_t sr_ref_rtp;
  uint64_t sr_ref_ntp;
};

static uint32_t rtx_now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint32_t)((uint64_t)ts.tv_sec * 1000ull + ts.tv_nsec / 1000000ull);
}

/* Payload offset = fixed header + extension block (CSRC always 0 here). */
static size_t rtp_payload_offset(const uint8_t* data, size_t size) {
  size_t hdr = 12;
  if (size >= 16 && (data[0] & 0x10)) {
    uint16_t words = (uint16_t)((data[hdr + 2] << 8) | data[hdr + 3]);
    hdr += 4 + 4u * words;
  }
  return hdr <= size ? hdr : size;
}

/*
 * Token-bucket send pacer. Refill at pacer_bps, spend per packet; when the
 * bucket goes negative, sleep until it would be level again. Runs on the
 * per-lane send worker, so a sleep delays only THIS peer's packets (the frame
 * thread already handed the access unit off via the lane ring).
 */
/* TEMP INSTRUMENT (send_ms decomposition): per-send-worker-thread accumulators.
 * xmit_rtp runs synchronously inside send_video on the lane's send worker, so
 * __thread isolates each lane. send_video resets them, xmit_rtp accumulates the
 * three segments (pacer sleep / send_mtx acquire wait / locked encrypt+send),
 * send_video logs the split when a send is slow. Tells us where a 100ms send
 * goes: pace, mutex contention, or the socket. Remove once the tail is fixed. */
static __thread uint64_t sb_pace_ns, sb_lockwait_ns, sb_srtp_ns, sb_send_ns;
static __thread int      sb_pkts;
static inline uint64_t sb_mono_ns(void) {
  struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static uint64_t sb_mono_us(void) {
  return sb_mono_ns() / 1000u;
}

/* A retransmission takes its budget ahead of the media (pacer_shared_take_rtx). */
static void peer_connection_pace_rtx(PeerConnection* pc, size_t bytes) {
  uint32_t bps = pc->pacer_bps;
  if (bps == 0) return;
  uint64_t wait_ns = pacer_shared_take_rtx(&pc->pacer, bps, bytes, sb_mono_ns());
  if (wait_ns == 0) return;
  struct timespec ts;
  ts.tv_sec = (time_t)(wait_ns / 1000000000ull);
  ts.tv_nsec = (long)(wait_ns % 1000000000ull);
  nanosleep(&ts, NULL);
}

/* `video` packets draw on the queue behind them (pacer_video_queue): the rest of the
 * access unit and the bytes waiting in the caller's ring, against the queue limit
 * send_video was given for that access unit; the pace rate rises when that would not
 * drain within it. Other packets (audio, retransmissions) see no backlog but draw on the
 * same bucket. */
static void peer_connection_abandon_au(PeerConnection* pc) {
  if (pc->au_abandoned) return;
  pc->au_abandoned = 1;
  /* The viewer must see the hole: a video sequence number is drawn at send, so without
   * this the packets after the abandoned ones would be contiguous and the browser would
   * decode deltas against a keyframe it never got without a NACK or a PLI. The FEC path
   * stamped the abandoned packet's sequence number before this point. */
  if (!pc->config.fec) {
    pthread_mutex_lock(&pc->send_mtx);
    pc->video_seq.next++;
    pthread_mutex_unlock(&pc->send_mtx);
  }
}

/* Wait out `wait_ns` of media pacing in naps of at most a slice; after each whole slice napped
 * the service runs, so the connection keeps being pumped through a long wait, and a wait shorter
 * than a slice (every packet at a fast pace) is one nap with no service. */
static void peer_connection_pace_wait(PeerConnection* pc, uint64_t wait_ns) {
  const uint64_t slice_ns = (uint64_t)PEER_PACE_SERVICE_SLICE_MS * 1000000ull;
  const uint64_t deadline_ns = sb_mono_ns() + wait_ns;
  for (;;) {
    const uint64_t now_ns = sb_mono_ns();
    if (now_ns >= deadline_ns) return;
    const uint64_t left_ns = deadline_ns - now_ns;
    const uint64_t nap_ns = left_ns < slice_ns ? left_ns : slice_ns;
    struct timespec ts = {.tv_sec = 0, .tv_nsec = (long)nap_ns};
    nanosleep(&ts, NULL);
    if (nap_ns == slice_ns && pc->pace_service_fn) pc->pace_service_fn(pc->pace_service_ctx);
  }
}

static void peer_connection_pace(PeerConnection* pc, size_t bytes, int video) {
  uint32_t bps = pc->pacer_bps;
  if (bps == 0) return;

  uint64_t now_ns = sb_mono_ns();
  uint64_t queued = 0, queued_for = 0;
  uint64_t queue_limit_ns = PACER_QUEUE_LIMIT_NS;
  if (video) {
    uint64_t ring_bytes = 0, ring_wait_ns = 0;
    if (pc->backlog_fn) pc->backlog_fn(pc->backlog_ctx, &ring_bytes, &ring_wait_ns);
    queue_limit_ns = pc->pace_queue_limit_ns;
    pacer_queue q = pacer_video_queue(queue_limit_ns, pc->pace_queue_bytes > bytes ? pc->pace_queue_bytes : bytes,
                                      now_ns - pc->pace_queue_start_ns, ring_bytes, ring_wait_ns);
    queued = q.bytes;
    queued_for = q.waited_ns;
    if (pc->leaving_fn) {
      const int fate = pc->leaving_fn(pc->leaving_ctx);
      if (fate == PEER_AU_SUPERSEDED ||
          pacer_abandons(fate == PEER_AU_LEAVING, bps, queued, queued_for, queue_limit_ns)) {
        peer_connection_abandon_au(pc);
        return;
      }
    }
  }
  uint64_t wait_ns = pacer_shared_take(&pc->pacer, bps, queued, queued_for, bytes, now_ns, queue_limit_ns);
  if (video) pc->pace_queue_bytes = pc->pace_queue_bytes > bytes ? pc->pace_queue_bytes - bytes : 0;
  if (wait_ns == 0) return;
  peer_connection_pace_wait(pc, wait_ns);
}

void peer_connection_test_open_media(PeerConnection* pc, peer_tx_tap_fn tap, void* ctx) {
  if (!pc) return;
  pc->tx_tap = tap;
  pc->tx_tap_ctx = ctx;
  pc->state = tap ? PEER_CONNECTION_COMPLETED : PEER_CONNECTION_NEW;
}

void peer_connection_set_send_leaving(PeerConnection* pc, peer_leaving_fn fn, void* ctx) {
  if (!pc) return;
  pc->leaving_fn = fn;
  pc->leaving_ctx = ctx;
}

void peer_connection_set_pace_service(PeerConnection* pc, peer_pace_service_fn fn, void* ctx) {
  if (!pc) return;
  pc->pace_service_fn = fn;
  pc->pace_service_ctx = ctx;
}

void peer_connection_set_send_backlog(PeerConnection* pc, peer_backlog_fn fn, void* ctx) {
  if (!pc) return;
  pc->backlog_fn = fn;
  pc->backlog_ctx = ctx;
}

void peer_connection_set_pacer_bps(PeerConnection* pc, uint32_t bps) {
  if (pc) pc->pacer_bps = bps;
}

uint32_t peer_connection_pacer_bps(PeerConnection* pc) {
  return pc ? pc->pacer_bps : 0;
}

int peer_connection_playout_delay_negotiated(PeerConnection* pc) {
  return pc && atomic_load_explicit(&pc->pd_ext_id, memory_order_acquire) != 0;
}

void peer_connection_set_playout_delay(PeerConnection* pc, uint32_t min_ms, uint32_t max_ms, int include) {
  if (!pc) return;
  rtp_playout_delay_encode(min_ms, max_ms, pc->pd_bytes);
  pc->pd_send = include ? 1 : 0;
}

/* Room an RTP packet buffer keeps free for the SRTP trailer; extension growth
 * stays inside the rest. Both encoders use CONFIG_MTU + 128 bytes. */
#define RTP_SEND_BUF_CAP (CONFIG_MTU + 128 - 32)

static int peer_connection_twcc_on(PeerConnection* pc) {
  return atomic_load_explicit(&pc->twcc_negotiated, memory_order_acquire);
}

/* Give an outgoing RTP packet its transport-wide seq element (value zero until
 * the send lock stamps it). Called at the send chokepoint for every packet so
 * the packet that FEC protects and RTX stores has its final layout. */
static size_t peer_connection_twcc_reserve(PeerConnection* pc, uint8_t* data, size_t size) {
  if (!peer_connection_twcc_on(pc)) return size;
  if (twcc_ext_reserve(data, &size, RTP_SEND_BUF_CAP, pc->twcc_ext_id) != 0) {
    LOGW("twcc: cannot add the transport-wide seq extension; packet goes unstamped");
  }
  return size;
}

/* Stamp the next transport-wide seq, tag the packet with the active probe
 * cluster and append its sent record. Caller holds send_mtx and calls this
 * immediately before srtp_protect. */
static void peer_connection_twcc_stamp(PeerConnection* pc, uint8_t* data, size_t size) {
  if (!peer_connection_twcc_on(pc)) return;
  twcc_sender_stamp(&pc->twcc_tx, data, size, sb_mono_us());
}

static void peer_connection_rtx_store(PeerConnection* pc, const uint8_t* data, size_t size);

/* Final transmit tail shared by media and FEC packets: SRTP protect, pace,
 * send. (The pre-SRTP form is what FEC protects, so XOR accumulation happens
 * before this is called.) */
static void peer_connection_xmit_rtp(PeerConnection* pc, uint8_t* data, size_t size, int video_media) {
  /* Pace BEFORE taking the send lock (sleeps must never hold it); budget on
   * the approximate on-wire size (payload + ~10-byte SRTP auth trailer). */
  uint64_t t0 = sb_mono_ns();
  const int video_pkt = size >= 12 && (rtp_is_video_pt(data[1] & 0x7F) || (data[1] & 0x7F) == PT_RED);
  if (video_pkt && pc->au_abandoned) { /* the rest of an abandoned access unit */
    pc->sr_pending_media = 0;
    return;
  }
  peer_connection_pace(pc, size + 10, video_pkt);
  if (video_pkt && pc->au_abandoned) {
    pc->sr_pending_media = 0;
    return;
  }
  if (pc->sr_pending_media) { /* sender-report totals count the packets that leave */
    pc->sr_packets_sent++;
    pc->sr_octets_sent += pc->sr_pending_octets;
    pc->sr_pending_media = 0;
  }
  uint64_t t1 = sb_mono_ns();
  pthread_mutex_lock(&pc->send_mtx);
  uint64_t t2 = sb_mono_ns();
  if (video_media) {
    /* The video seq is drawn here, under the lock that orders the wire, and
     * only then does the retransmission history keep the packet. */
    send_seq_write(&pc->video_seq, data);
    peer_connection_rtx_store(pc, data, size);
  }
  peer_connection_twcc_stamp(pc, data, size);
  if (pc->tx_tap) { /* test-only: the packet as it would be protected and sent */
    pc->tx_tap(pc->tx_tap_ctx, data, size);
    pthread_mutex_unlock(&pc->send_mtx);
    return;
  }
  int prot_len = (int)size;
  int prot_ok = dtls_srtp_encrypt_rtp_packet(&pc->dtls_srtp, data, &prot_len) == 0;
  uint64_t t2b = sb_mono_ns();
  if (prot_ok) agent_send(&pc->agent, data, (size_t)prot_len);
  uint64_t t3 = sb_mono_ns();
  pthread_mutex_unlock(&pc->send_mtx);
  sb_pace_ns += t1 - t0;         /* TEMP INSTRUMENT: pacer sleep        */
  sb_lockwait_ns += t2 - t1;     /* TEMP INSTRUMENT: send_mtx acquire   */
  sb_srtp_ns += t2b - t2;        /* TEMP INSTRUMENT: SRTP encrypt       */
  sb_send_ns += t3 - t2b;        /* TEMP INSTRUMENT: agent_send/sendto  */
  sb_pkts++;
}

/* Record one outgoing media packet (final pre-SRTP form) for NACK-driven
 * retransmission. Send-worker thread; the NACK reader holds the same mutex. */
static void peer_connection_rtx_store(PeerConnection* pc, const uint8_t* data, size_t size) {
  if (!pc->rtx_hist.slots) return;
  pthread_mutex_lock(&pc->rtx_mtx);
  rtx_history_store(&pc->rtx_hist, data, size, rtx_now_ms());
  pthread_mutex_unlock(&pc->rtx_mtx);
}

/* Build the RTX packet answering `seq` (RFC 4588: original header with RTX
 * SSRC/PT/seq, payload = 2-byte OSN + original payload) into `buf`. Returns its
 * length, 0 when the history no longer holds `seq`. RTX thread. */
static size_t peer_connection_rtx_build(PeerConnection* pc, uint16_t seq, uint8_t* buf) {
  size_t out_len = 0;
  pthread_mutex_lock(&pc->rtx_mtx);
  rtx_slot_t* slot = rtx_history_find(&pc->rtx_hist, seq);
  /* The pair the offer made for the original's codec; none when the answer kept no RTX for it. */
  if (!slot) rtx_stats_on_miss(&pc->rtx_st);
  const int orig_pt = slot ? (slot->data[1] & 0x7f) : -1;
  const int rtx_pt = rtp_rtx_pt(orig_pt, pc->video_dual);
  const MediaCodec orig_codec = orig_pt == PT_H265 ? CODEC_H265 : CODEC_H264;
  if (slot && rtx_pt >= 0 && (pc->rtx_codecs & (1u << orig_codec))) {
    size_t off = rtp_payload_offset(slot->data, slot->len);
    /* header + extensions verbatim, then OSN, then original payload */
    memcpy(buf, slot->data, off);
    buf[off]     = (uint8_t)(seq >> 8);          /* OSN */
    buf[off + 1] = (uint8_t)(seq & 0xFF);
    memcpy(buf + off + 2, slot->data + off, slot->len - off);
    out_len = slot->len + 2;
    /* rewrite identity: RTX PT (marker preserved), own seq, RTX SSRC */
    uint16_t rseq = pc->rtx_seq++;
    buf[1] = (uint8_t)((buf[1] & 0x80) | rtx_pt);
    buf[2] = (uint8_t)(rseq >> 8);
    buf[3] = (uint8_t)(rseq & 0xFF);
    buf[8] = 0; buf[9] = 0; buf[10] = 0; buf[11] = RTX_SSRC;
  }
  pthread_mutex_unlock(&pc->rtx_mtx);
  return out_len;
}

/* The RTX thread: take a queued seq, draw its budget from the shared pacer
 * (sleeping outside every lock), then send it. */
static void* peer_connection_rtx_main(void* arg) {
  PeerConnection* pc = (PeerConnection*)arg;
  uint8_t buf[RTX_SLOT_BYTES + 2 + 64];   /* +OSN +SRTP trailer slack */
  for (;;) {
    pthread_mutex_lock(&pc->rtx_mtx);
    while (!atomic_load(&pc->rtx_stop) && pc->rtx_q.n == 0)
      pthread_cond_wait(&pc->rtx_cv, &pc->rtx_mtx);
    if (atomic_load(&pc->rtx_stop)) {
      pthread_mutex_unlock(&pc->rtx_mtx);
      return NULL;
    }
    uint16_t seq = 0;
    uint32_t queued_ms = 0, stale = 0;
    int have = rtx_queue_pop(&pc->rtx_q, rtx_now_ms(), &seq, &queued_ms, &stale);
    rtx_stats_on_stale(&pc->rtx_st, stale);
    pthread_mutex_unlock(&pc->rtx_mtx);
    if (!have) continue;

    size_t out_len = peer_connection_rtx_build(pc, seq, buf);
    if (out_len == 0) {
      pthread_mutex_lock(&pc->rtx_mtx);
      rtx_queue_done(&pc->rtx_q, seq);
      pthread_mutex_unlock(&pc->rtx_mtx);
      continue;
    }
    peer_connection_pace_rtx(pc, out_len + 10);
    const uint32_t now_ms = rtx_now_ms();
    pthread_mutex_lock(&pc->rtx_mtx);
    rtx_stats_on_sent(&pc->rtx_st, now_ms - queued_ms);
    rtx_history_mark_sent(&pc->rtx_hist, seq, now_ms);
    rtx_queue_done(&pc->rtx_q, seq);
    pthread_mutex_unlock(&pc->rtx_mtx);
    pthread_mutex_lock(&pc->send_mtx);
    peer_connection_twcc_stamp(pc, buf, out_len);
    int prot_len = (int)out_len;
    if (dtls_srtp_encrypt_rtp_packet(&pc->dtls_srtp, buf, &prot_len) == 0)
      agent_send(&pc->agent, buf, (size_t)prot_len);
    pthread_mutex_unlock(&pc->send_mtx);
  }
}

/* Queue one NACKed sequence number for retransmission. Reactor thread: takes
 * only rtx_mtx and never sleeps; the pace happens on the RTX thread. A repeat
 * NACK inside the guard of the last send (half an RTT), for a seq already queued, or
 * one that finds the queue full, is dropped (the receiver NACKs again). */
static void peer_connection_rtx_resend(PeerConnection* pc, uint16_t seq) {
  pthread_mutex_lock(&pc->rtx_mtx);
  uint32_t now = rtx_now_ms();
  uint32_t rtt_ms = 0;
  rtx_rtt rtt = {.known = peer_connection_rtt_ms(pc, &rtt_ms) == 0, .ms = rtt_ms};
  rtx_slot_t* slot = rtx_stats_on_nack_seq(&pc->rtx_st, &pc->rtx_hist, seq, now, rtx_guard_ms(rtt));
  if (slot) {
    if (!pc->rtx_thread_started) {
      if (pthread_create(&pc->rtx_thread, NULL, peer_connection_rtx_main, pc) != 0) {
        pthread_mutex_unlock(&pc->rtx_mtx);
        LOGE("rtx thread start failed");
        return;
      }
      pc->rtx_thread_started = 1;
    }
    rtx_push_result r = rtx_queue_push(&pc->rtx_q, seq, now);
    if (r == RTX_PUSH_DUP) rtx_stats_on_dup(&pc->rtx_st);
    if (r == RTX_PUSH_QUEUED) pthread_cond_signal(&pc->rtx_cv);
  }
  pthread_mutex_unlock(&pc->rtx_mtx);
}

/* Parse one RTCP Generic NACK (RTPFB fmt=1) and retransmit every named seq.
 * FCI = N x { PID(16) | BLP(16) }: PID itself plus each set BLP bit (PID+i+1). */
static void peer_connection_handle_nack(PeerConnection* pc, const uint8_t* fb, size_t len) {
  if (!pc->config.rtx || !pc->rtx_hist.slots || len < 16) return;
  size_t fci = 12;                       /* hdr(4) + sender ssrc + media ssrc */
  while (fci + 4 <= len) {
    uint16_t pid = (uint16_t)((fb[fci] << 8) | fb[fci + 1]);
    uint16_t blp = (uint16_t)((fb[fci + 2] << 8) | fb[fci + 3]);
    peer_connection_rtx_resend(pc, pid);
    for (int i = 0; i < 16; i++) {
      if (blp & (1u << i)) peer_connection_rtx_resend(pc, (uint16_t)(pid + i + 1));
    }
    fci += 4;
  }
}

/* One XOR repair packet per this many media packets (or at frame end with at
 * least 2 accumulated). Repairs any SINGLE loss within the group. */
#define FEC_GROUP_SIZE 6

/* Accumulate one media packet (its FINAL pre-SRTP form: header + extensions +
 * payload, PT still the media PT, seq already final) into the open FEC group.
 * Field layout per RFC 5109 §7.4: the FEC header recovers P/X/CC/M/PT/TS/len
 * by XOR; the level-0 payload XOR covers everything after the fixed 12-byte
 * header. */
static void peer_connection_fec_accumulate(PeerConnection* pc, const uint8_t* data, size_t size) {
  if (size < 12) return;
  size_t plen = size - 12;
  if (plen > sizeof(pc->fec_xor)) plen = sizeof(pc->fec_xor);

  if (pc->fec_group_cnt == 0) {
    pc->fec_snbase = (uint16_t)((data[2] << 8) | data[3]);
    pc->fec_maxlen = 0;
    pc->fec_len_xor = 0;
    memset(pc->fec_hdr_xor, 0, sizeof(pc->fec_hdr_xor));
    memset(pc->fec_ts_xor, 0, sizeof(pc->fec_ts_xor));
    memset(pc->fec_xor, 0, sizeof(pc->fec_xor));
  }

  pc->fec_hdr_xor[0] ^= data[0] & 0x3F;          /* P, X, CC                  */
  pc->fec_hdr_xor[1] ^= data[1];                 /* M, PT                     */
  for (int i = 0; i < 4; i++) pc->fec_ts_xor[i] ^= data[4 + i];
  pc->fec_len_xor ^= (uint16_t)plen;
  /* XOR the post-header bytes, but with the MUTABLE header extension zeroed:
   * libwebrtc's receiver zeroes the transport-wide seq before FEC decode
   * (RtpPacket::ZeroMutableExtensions, webrtc bug 7859), and ours is stamped
   * after FEC accumulation, so parity over the live value would yield corrupt
   * recoveries. abs-capture-time (id 4) is NOT mutable. */
  size_t tw_lo = 0, tw_hi = 0;
  if (peer_connection_twcc_on(pc)) {
    size_t off = 0, len = 0;
    if (twcc_ext_find(data, size, pc->twcc_ext_id, &off, &len) && off >= 12) {
      tw_lo = off - 12;
      tw_hi = tw_lo + len;
    }
  }
  for (size_t i = 0; i < plen; i++) {
    uint8_t b = data[12 + i];
    if (tw_hi && i >= tw_lo && i < tw_hi) b = 0;
    pc->fec_xor[i] ^= b;
  }
  if (plen > pc->fec_maxlen) pc->fec_maxlen = plen;
  memcpy(pc->fec_last_hdr, data, 12);
  pc->fec_group_cnt++;
}

/* Emit the repair packet for the open group (RED-encapsulated ULPFEC on the
 * same SSRC, next sequence number) and reset the group. */
static void peer_connection_fec_flush(PeerConnection* pc) {
  int cnt = pc->fec_group_cnt;
  if (cnt < 2) { pc->fec_group_cnt = 0; return; }

  uint8_t buf[12 + 8 + 1 + 10 + 4 + sizeof(pc->fec_xor)];
  uint16_t seq = pc->out_seq++;

  /* RTP header: V=2, M=0, PT=RED; TS/SSRC from the last protected packet. */
  buf[0] = 0x80;
  buf[1] = PT_RED;
  buf[2] = (uint8_t)(seq >> 8);
  buf[3] = (uint8_t)(seq & 0xFF);
  memcpy(buf + 4, pc->fec_last_hdr + 4, 4);   /* timestamp */
  memcpy(buf + 8, pc->fec_last_hdr + 8, 4);   /* SSRC      */

  size_t off = 12;
  off = peer_connection_twcc_reserve(pc, buf, off);   /* repair packets are stamped too */
  buf[off++] = PT_ULPFEC & 0x7F;              /* RED header: F=0, block PT   */

  /* FEC header (10 bytes, RFC 5109 §7.3): E=0, L=0 (16-bit mask). */
  buf[off++] = pc->fec_hdr_xor[0];            /* E|L=0 | P|X|CC recovery     */
  buf[off++] = pc->fec_hdr_xor[1];            /* M | PT recovery             */
  buf[off++] = (uint8_t)(pc->fec_snbase >> 8);
  buf[off++] = (uint8_t)(pc->fec_snbase & 0xFF);
  memcpy(buf + off, pc->fec_ts_xor, 4); off += 4;
  buf[off++] = (uint8_t)(pc->fec_len_xor >> 8);
  buf[off++] = (uint8_t)(pc->fec_len_xor & 0xFF);

  /* Level 0 header: protection length + mask (bit i of the 16 = snbase+i,
   * MSB first; the group is consecutive). */
  uint16_t mask = (uint16_t)(((1u << cnt) - 1u) << (16 - cnt));
  buf[off++] = (uint8_t)(pc->fec_maxlen >> 8);
  buf[off++] = (uint8_t)(pc->fec_maxlen & 0xFF);
  buf[off++] = (uint8_t)(mask >> 8);
  buf[off++] = (uint8_t)(mask & 0xFF);

  memcpy(buf + off, pc->fec_xor, pc->fec_maxlen);
  off += pc->fec_maxlen;

  pc->fec_group_cnt = 0;
  peer_connection_xmit_rtp(pc, buf, off, 0);
}

/* RED-encapsulate a media packet in place: 1-byte RED header (F=0 | media PT)
 * inserted at the start of the payload (after header + extensions), RTP PT
 * rewritten to RED. Returns the new size. */
static size_t peer_connection_red_wrap(uint8_t* data, size_t size) {
  size_t hdr = 12;
  if (data[0] & 0x10) {                        /* X bit: skip extension block */
    if (size < hdr + 4) return size;
    uint16_t words = (uint16_t)((data[hdr + 2] << 8) | data[hdr + 3]);
    hdr += 4 + 4u * words;
  }
  if (size < hdr) return size;
  memmove(data + hdr + 1, data + hdr, size - hdr);
  uint8_t media_pt = data[1] & 0x7F;
  data[hdr] = media_pt;                        /* F=0 | block PT              */
  data[1] = (data[1] & 0x80) | PT_RED;
  return size + 1;
}

static void peer_connection_outgoing_rtp_packet(uint8_t* data, size_t size, void* user_data) {
  PeerConnection* pc = (PeerConnection*)user_data;
  /* On the first packet of each outgoing VIDEO access unit (the connection's
   * video PT, PT_H264 or PT_H265; detected by RTP-timestamp change) add abs-capture-time so Chrome can
   * compute skew-free glass-to-glass latency.
   *
   * All insertions happen here — a single send chokepoint — BEFORE srtp_protect
   * so the extension is authenticated.  rtp_insert_extensions always rebuilds the
   * extension state from a clean 12-byte-header assumption (no X-bit guard): the
   * FU-A packetizer sets extension=0 once before its fragment loop and reuses the
   * encoder buffer, so a stale X bit from fragment 1 persists into 2..N; guarding
   * on X there would forward X=1 packets with no real extension → ~75% loss.
   * Verified by the live-decode E2E (framesDecoded>0, zero loss).               */
  if (size >= 12 && rtp_is_video_pt(data[1] & 0x7f)) {
    /* Extract the RTP timestamp from the packet (bytes 4..7, big-endian). */
    uint32_t rtp_ts = ((uint32_t)data[4] << 24) | ((uint32_t)data[5] << 16)
                    | ((uint32_t)data[6] <<  8) |  (uint32_t)data[7];
    int is_first_packet = (rtp_ts != pc->last_rtp_ts);
    pc->last_rtp_ts = rtp_ts;

    /* Playout-delay rides every packet of a frame the caller marked, only when the
     * answer kept the extension. */
    uint8_t pd_id = pc->pd_send ? atomic_load_explicit(&pc->pd_ext_id, memory_order_acquire) : 0;
    size = rtp_insert_extensions_pd(data, size, is_first_packet, pc->cur_frame_capture_ntp, pd_id, pc->pd_bytes);

    /* Track cumulative counters for RTCP SR.  Payload length = total packet
     * size minus the 12-byte RTP fixed header (the extension is already part
     * of the packet at this point, but SR octet count counts only payload
     * octets per RFC 3550 §6.4.1; subtract the header only, not the ext).  */
    pc->sr_pending_octets = size > 12 ? (uint32_t)(size - 12) : 0;
    pc->sr_pending_media = 1;
  }
  /* Every outgoing RTP packet (video, audio) carries the transport-wide seq
   * element; the value is stamped under send_mtx at the transmit tail. */
  if (size >= 12) size = peer_connection_twcc_reserve(pc, data, size);
  if (pc->config.fec && size >= 12 && rtp_is_video_pt(data[1] & 0x7F)) {
    /* FEC path: the chokepoint owns the sequence space (media + repair
     * packets interleave on one SSRC), so re-stamp the encoder's seq. */
    uint8_t media_pt = data[1] & 0x7F;
    uint16_t seq = pc->out_seq++;
    data[2] = (uint8_t)(seq >> 8);
    data[3] = (uint8_t)(seq & 0xFF);
    int frame_end = (data[1] & 0x80) != 0;     /* marker = last pkt of AU    */

    peer_connection_fec_accumulate(pc, data, size);   /* pre-RED media form  */
    size = peer_connection_red_wrap(data, size);
    peer_connection_xmit_rtp(pc, data, size, 0);

    /* CRITICAL: the FU-A packetizer REUSES this buffer for the next fragment
     * and rewrites payload/seq/marker but NOT the PT byte (same buffer-reuse
     * trap the extensions comment above describes). Leaving PT=RED here makes
     * every subsequent fragment skip this branch and go out unstamped/unwrapped
     * on the encoder's own seq space — two interleaved sequence spaces, and
     * the receiver rejects nearly everything. Restore the media PT. */
    data[1] = (uint8_t)((frame_end ? 0x80 : 0x00) | media_pt);

    if (pc->fec_group_cnt >= FEC_GROUP_SIZE ||
        (frame_end && pc->fec_group_cnt >= 2)) {
      peer_connection_fec_flush(pc);
    }
    return;
  }
  peer_connection_xmit_rtp(pc, data, size, size >= 12 && rtp_is_video_pt(data[1] & 0x7F));
}

/*
 * DTLS handshake fragment reassembly for ClientHello
 *
 * Firefox with DTLS 1.3 + PQC sends ~1531 byte ClientHello which gets fragmented.
 * mbedtls does not support reassembling fragmented ClientHello messages.
 * We reassemble fragments here before passing to mbedtls.
 *
 * DTLS record header (13 bytes):
 *   [0]      Content type (22 = handshake)
 *   [1-2]    Version
 *   [3-4]    Epoch
 *   [5-10]   Sequence number (6 bytes)
 *   [11-12]  Length
 *
 * Handshake message header (12 bytes, after record header):
 *   [0]      Handshake type (1 = ClientHello)
 *   [1-3]    Total message length (24-bit big-endian)
 *   [4-5]    Message sequence
 *   [6-8]    Fragment offset (24-bit big-endian)
 *   [9-11]   Fragment length (24-bit big-endian)
 */

#define DTLS_RECORD_HEADER_LEN 13
#define DTLS_HANDSHAKE_HEADER_LEN 12
#define DTLS_CONTENT_TYPE_HANDSHAKE 22
#define DTLS_HANDSHAKE_TYPE_CLIENT_HELLO 1
#define DTLS_MAX_HANDSHAKE_SIZE 4096

/* Fragment reassembly state - stored per-connection to support multiple peers */
struct dtls_fragment_state_s {
  uint8_t data[DTLS_MAX_HANDSHAKE_SIZE];
  uint8_t covered[DTLS_MAX_HANDSHAKE_SIZE / 8]; /* Which bytes have arrived */
  uint32_t total_len;                           /* Expected total handshake message length */
  uint32_t received_len;                        /* Distinct bytes received so far */
  uint16_t msg_seq;                             /* Message sequence number */
  uint8_t version[2];                           /* DTLS version from the message-start fragment */
  uint8_t epoch[2];                             /* Epoch from the message-start fragment */
  uint8_t seq_num[6];                           /* Sequence number from the message-start fragment */
  int have_header;                              /* Record header captured (offset 0 has arrived) */
  int active;                                   /* Reassembly in progress */
};

/* Mark [offset, offset+len) delivered and return how many bytes that newly
 * covered. A retransmitted or overlapping fragment contributes only whatever
 * it is the first to deliver. */
static uint32_t dtls_frag_mark(dtls_fragment_state_t* frag, uint32_t offset, uint32_t len) {
  uint32_t newly = 0;
  for (uint32_t i = offset; i < offset + len; i++) {
    uint8_t bit = (uint8_t)(1u << (i & 7));
    if (!(frag->covered[i >> 3] & bit)) {
      frag->covered[i >> 3] |= bit;
      newly++;
    }
  }
  return newly;
}

/* Test-only: armed by peer_connection_test_arm_clienthello_drop(count) (wired to
 * the SDK_LOCAL_TEST_DRIVER MQTT control action "drop_clienthello_head"). Drops
 * the next `count` INBOUND ClientHello fragments carrying offset 0, so the peer's
 * next hello arrives tail-first with its head missing — the field shape from bug
 * report a655c70e, where the head was lost on the relay path. Recovery is the
 * peer's own flight retransmit; a reassembler that cannot hold the orphan tail
 * fails the handshake instead and never gets there. Never set on a real device. */
static volatile int g_test_ch_drop_remaining = 0;
void peer_connection_test_arm_clienthello_drop(int count) { g_test_ch_drop_remaining = count; }

static uint32_t read_uint24_be(const uint8_t* p) {
  return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
}

static void write_uint24_be(uint8_t* p, uint32_t val) {
  p[0] = (val >> 16) & 0xFF;
  p[1] = (val >> 8) & 0xFF;
  p[2] = val & 0xFF;
}

/* peer_connection_dtls_srtp_recv — the mbedtls BIO recv callback.
 *
 * Contract with mbedtls (callers MUST NOT relax this — getting it wrong is
 * silent and ends in MBEDTLS_ERR_SSL_TIMEOUT loops):
 *
 *   - Return > 0  ........... bytes copied into buf for ONE DTLS record. mbedtls
 *                             may call us again inside the same ssl_read if it
 *                             needs more bytes (continuation / next record).
 *   - Return MBEDTLS_ERR_SSL_WANT_READ  ... no data available right now; mbedtls
 *                             treats this as "poll again later" via its timer.
 *   - Any other negative .... hard error; mbedtls aborts the read.
 *
 * Cache invariant: pc->agent_ret/pc->agent_buf hold ONE wire packet that the
 * outer dispatch loop in peer_connection_loop just stashed via agent_recv.
 * This callback serves it ONCE and then clears pc->agent_ret. Without that
 * clear, mbedtls re-reads the same record on every internal read and (at
 * steady-state bulk traffic) the decrypted SCTP DATA chunks never reach the
 * application — the sender's send buffer fills to its 4 MB cap and stays.
 *
 * NON-BLOCKING (this is the real fix for the reactor-freeze bug — the
 * dtls_srtp.c step-wise conversion alone is not enough, because THIS
 * function, not dtls_srtp_udp_recv in dtls_srtp.c, is the BIO recv mbedtls
 * actually calls: peer_connection_create_sdp() overrides
 * dtls_srtp->udp_recv/udp_send to peer_connection_dtls_srtp_recv/_send right
 * after dtls_srtp_init(), for every PeerConnection). This function used to
 * retry `agent_recv()` in an internal loop up to CONFIG_TLS_READ_TIMEOUT
 * (3000) times whenever no cached packet was available (the `while
 * (recv_max < CONFIG_TLS_READ_TIMEOUT ...)` below). agent_recv() ultimately
 * calls agent_socket_recv(), which blocks in select() for up to
 * AGENT_POLL_TIMEOUT (1ms) per attempt — so a SINGLE call to this function
 * could genuinely block the calling thread for ~3000 * 1ms ≈ 3 seconds via
 * real syscalls, not just spin. With dtls_srtp_do_handshake()'s outer retry
 * loop removed (see dtls_srtp.c), one handshake step now calls this function
 * only a small, bounded number of times — but each of THOSE calls could
 * still eat up to ~3s if this internal loop were left in place, still
 * enough to starve every other peer on the single-threaded reactor for
 * seconds at a time. So this is now a SINGLE attempt: try agent_recv() once;
 * if there's nothing usable, return MBEDTLS_ERR_SSL_WANT_READ immediately
 * (bounded to agent_recv's own ~1ms select() wait) and let the next
 * peer_connection_loop() tick — reached via dtls_srtp_do_handshake's
 * DTLS_SRTP_HS_WANT step return — bring us back. This is safe for the
 * ClientHello fragment-reassembly path below too: `frag` is
 * pc->frag_state, which persists across calls, so an in-progress
 * reassembly picks up exactly where it left off on the next call instead of
 * blocking here waiting for the remaining fragments to arrive. */
static int peer_connection_dtls_srtp_recv(void* ctx, unsigned char* buf, size_t len) {
  int ret = -1;
  DtlsSrtp* dtls_srtp = (DtlsSrtp*)ctx;
  PeerConnection* pc = (PeerConnection*)dtls_srtp->user_data;
  dtls_fragment_state_t* frag = pc->frag_state;
  uint8_t recv_buf[2048];

  if (pc->agent_ret > 0 && (size_t)pc->agent_ret <= len) {
    int n = pc->agent_ret;
    memcpy(buf, pc->agent_buf, n);
    pc->agent_ret = 0;  /* single-shot: see contract above */
    return n;
  }

  /* This direct agent_recv() path only makes sense during the CONNECTED-state
   * handshake (before the COMPLETED-state outer dispatch loop takes over
   * pre-fetching packets into pc->agent_ret/pc->agent_buf, per the cache
   * invariant above). Matches the defensive intent of the old loop's
   * `&& pc->state == PEER_CONNECTION_CONNECTED` guard. */
  if (pc->state != PEER_CONNECTION_CONNECTED) {
    return MBEDTLS_ERR_SSL_WANT_READ;
  }

  ret = agent_recv(&pc->agent, recv_buf, sizeof(recv_buf));

  if (ret <= 0) {
    /* ret == 0: a STUN packet (incl. any consent response) was consumed
     * internally by agent_recv. ret < 0: nothing available this attempt.
     * Either way there is no DTLS payload to hand back right now — tell
     * mbedtls to retry rather than spinning here for it ourselves. */
    return MBEDTLS_ERR_SSL_WANT_READ;
  }

  /* Check if this is a DTLS handshake record */
  if (ret < DTLS_RECORD_HEADER_LEN + DTLS_HANDSHAKE_HEADER_LEN) {
    /* Too short to be a handshake, pass through */
    memcpy(buf, recv_buf, ret);
    return ret;
  }

  uint8_t content_type = recv_buf[0];
  if (content_type != DTLS_CONTENT_TYPE_HANDSHAKE) {
    /* Not a handshake message, pass through */
    memcpy(buf, recv_buf, ret);
    return ret;
  }

  /* Parse handshake header (starts after 13-byte record header) */
  const uint8_t* hs = recv_buf + DTLS_RECORD_HEADER_LEN;
  uint8_t hs_type = hs[0];
  uint32_t hs_total_len = read_uint24_be(hs + 1);
  uint16_t hs_msg_seq = ((uint16_t)hs[4] << 8) | hs[5];
  uint32_t frag_offset = read_uint24_be(hs + 6);
  uint32_t frag_len = read_uint24_be(hs + 9);

  LOGD("Handshake: type=%d, total=%u, seq=%u, frag_off=%u, frag_len=%u",
       hs_type, hs_total_len, hs_msg_seq, frag_offset, frag_len);

  /* Only reassemble ClientHello (type 1) */
  if (hs_type != DTLS_HANDSHAKE_TYPE_CLIENT_HELLO) {
    /* Not ClientHello, pass through */
    memcpy(buf, recv_buf, ret);
    return ret;
  }

  /* Check if this is a fragmented message */
  if (frag_offset == 0 && frag_len == hs_total_len) {
    /* Not fragmented, pass through */
    LOGD("ClientHello not fragmented, passing through");
    memcpy(buf, recv_buf, ret);
    return ret;
  }

  /* Fragmented ClientHello - need to reassemble */
  LOGI("ClientHello fragmented: offset=%u, len=%u, total=%u", frag_offset, frag_len, hs_total_len);

  if (g_test_ch_drop_remaining > 0 && frag_offset == 0) {
    g_test_ch_drop_remaining--;
    LOGW("TEST: dropping inbound ClientHello head (total=%u, %d left) — simulating loss",
         hs_total_len, g_test_ch_drop_remaining);
    return MBEDTLS_ERR_SSL_WANT_READ;
  }

  /* A fragment that cannot be placed is dropped, never forwarded. Handing
   * mbedtls a record whose handshake header says "bytes N..M of a larger
   * message" makes it parse the middle of a ClientHello as a whole one and
   * fail the handshake outright with MBEDTLS_ERR_SSL_DECODE_ERROR, which no
   * DTLS retransmission can undo — the connection is already failed. Dropping
   * leaves the peer's own flight retransmit free to deliver the message
   * again. */
  if (hs_total_len > DTLS_MAX_HANDSHAKE_SIZE - DTLS_HANDSHAKE_HEADER_LEN ||
      frag_offset + frag_len > hs_total_len) {
    LOGE("ClientHello fragment out of range (offset=%u len=%u total=%u) - dropping",
         frag_offset, frag_len, hs_total_len);
    frag->active = 0;
    return MBEDTLS_ERR_SSL_WANT_READ;
  }

  /* Fragments of one flight may arrive in any order, and the fragment holding
   * offset 0 is not guaranteed to come first, so any fragment of a message we
   * are not already assembling starts the reassembly wherever it lands. */
  if (!frag->active || hs_msg_seq != frag->msg_seq || hs_total_len != frag->total_len) {
    memset(frag, 0, sizeof(*frag));
    frag->active = 1;
    frag->total_len = hs_total_len;
    frag->msg_seq = hs_msg_seq;
    LOGI("Starting ClientHello reassembly, total_len=%u", hs_total_len);
  }

  /* The reconstructed record carries the header of the fragment that holds the
   * start of the message. Completion requires offset 0, so this is always set
   * by the time the message is handed on. */
  if (frag_offset == 0) {
    memcpy(frag->version, recv_buf + 1, 2);
    memcpy(frag->epoch, recv_buf + 3, 2);
    memcpy(frag->seq_num, recv_buf + 5, 6);
    frag->have_header = 1;
  }

  /* Copy fragment data (handshake payload, after 12-byte handshake header) */
  const uint8_t* frag_data = hs + DTLS_HANDSHAKE_HEADER_LEN;
  memcpy(frag->data + DTLS_HANDSHAKE_HEADER_LEN + frag_offset, frag_data, frag_len);
  /* Count only the bytes this fragment is the first to deliver. Summing
   * fragment lengths lets two overlapping fragments reach the total while the
   * message still has a hole, and that hole then ships to mbedtls inside a
   * well-formed-looking ClientHello. */
  frag->received_len += dtls_frag_mark(frag, frag_offset, frag_len);

  LOGI("Received fragment: offset=%u, len=%u, total_received=%u/%u",
       frag_offset, frag_len, frag->received_len, frag->total_len);

  /* Check if reassembly is complete */
  if (frag->received_len == frag->total_len && frag->have_header) {
    LOGI("ClientHello reassembly complete (%u bytes)", frag->total_len);

    /* Build the complete handshake header */
    frag->data[0] = DTLS_HANDSHAKE_TYPE_CLIENT_HELLO;
    write_uint24_be(frag->data + 1, frag->total_len);
    frag->data[4] = (frag->msg_seq >> 8) & 0xFF;
    frag->data[5] = frag->msg_seq & 0xFF;
    write_uint24_be(frag->data + 6, 0);  /* fragment_offset = 0 */
    write_uint24_be(frag->data + 9, frag->total_len);  /* fragment_length = total */

    /* Build complete DTLS record */
    uint32_t handshake_size = DTLS_HANDSHAKE_HEADER_LEN + frag->total_len;
    uint32_t total_record_len = DTLS_RECORD_HEADER_LEN + handshake_size;

    if (total_record_len > len) {
      LOGE("Reassembled message too large for buffer");
      frag->active = 0;
      return -1;
    }

    /* Build record header */
    buf[0] = DTLS_CONTENT_TYPE_HANDSHAKE;
    memcpy(buf + 1, frag->version, 2);
    memcpy(buf + 3, frag->epoch, 2);
    memcpy(buf + 5, frag->seq_num, 6);
    buf[11] = (handshake_size >> 8) & 0xFF;
    buf[12] = handshake_size & 0xFF;

    /* Copy handshake data */
    memcpy(buf + DTLS_RECORD_HEADER_LEN, frag->data, handshake_size);

    frag->active = 0;
    return total_record_len;
  }

  /* Not complete yet: more fragments still needed. Rather than blocking here
   * waiting for them (the old behavior), tell mbedtls WANT_READ and let the
   * reactor bring us back on a later tick — frag->active stays 1 so the next
   * call resumes this same reassembly. */
  return MBEDTLS_ERR_SSL_WANT_READ;
}

/* Test-only: armed by peer_connection_test_arm_flight_drop(count) (wired to the
 * SDK_LOCAL_TEST_DRIVER MQTT control action "drop_dtls_flight", compiled out of
 * production). Drops the next `count` server DTLS final flights — each begins
 * with a ChangeCipherSpec, content_type 0x14 — deterministically reproducing the
 * lost-final-flight wedge in e2e without flaky netem loss. count=1 loses the
 * original flight (recovered by the reactive resend when the peer retransmits);
 * count>=2 also loses that resend, leaving recovery to the peer's next
 * retransmit after its backed-off DTLS RTO. Never set on a real device.
 *
 * > **Not built:** a device-side timer that resends the final flight without
 * > waiting for the peer to retransmit. */
static volatile int g_test_drop_remaining = 0;
void peer_connection_test_arm_flight_drop(int count) { g_test_drop_remaining = count; }

static int peer_connection_dtls_srtp_send(void* ctx, const uint8_t* buf, size_t len) {
  DtlsSrtp* dtls_srtp = (DtlsSrtp*)ctx;
  PeerConnection* pc = (PeerConnection*)dtls_srtp->user_data;

  if (g_test_drop_remaining > 0 && len > 0 &&
      buf[0] == 0x14 /* ChangeCipherSpec = start of the server's final flight */) {
    g_test_drop_remaining--;
    LOGW("TEST: dropping server DTLS final flight (CCS, len=%zu, %d left) — simulating loss",
         len, g_test_drop_remaining);
    return (int)len;  /* lie to mbedtls: report the datagram as sent */
  }

  // LOGD("send %.4x %.4x, %ld", *(uint16_t*)buf, *(uint16_t*)(buf + 2), len);
  return agent_send(&pc->agent, buf, len);
}

/* RTPFB FMT 15: parse one transport-wide feedback and hand the per-packet
 * arrivals (receiver clock) to the registered callback. Reactor thread; the
 * estimator joins them with the sent records drained from this connection. */
static void peer_connection_handle_twcc(PeerConnection* pc, const uint8_t* fb_pkt, size_t len) {
  if (!pc->on_transport_feedback || !peer_connection_twcc_on(pc)) return;

  twcc_feedback fb;
  int rc = twcc_parse(fb_pkt, len, &fb);
  if (rc != 0) {
    LOGD("twcc: dropped malformed feedback (%d)", rc);
    return;
  }
  int64_t ref_us = twcc_ref_local_us(&pc->twcc_clock, fb.ref_time, (int64_t)sb_mono_us());
  twcc_arrival* out = fb.count ? malloc(fb.count * sizeof(*out)) : NULL;
  if (fb.count && !out) {
    LOGE("twcc: arrivals alloc failed");
    twcc_feedback_free(&fb);
    return;
  }
  size_t n = twcc_arrivals(&fb, ref_us, out, fb.count);
  if (n > 0) pc->on_transport_feedback(out, n, pc->config.user_data);
  free(out);
  twcc_feedback_free(&fb);
}

/* Receiver report → the round-trip sample for our video SSRC (LSR/DLSR against
 * our own SR send times). Loss reaches the estimator through transport-cc
 * feedback, not through the report's fraction-lost. */
static void peer_connection_walk_rr(void* ctx, uint32_t sender_ssrc, const rtcp_report* blocks, size_t n) {
  (void)sender_ssrc;
  PeerConnection* pc = (PeerConnection*)ctx;
  LOGD("RTCP_RR");
  uint64_t now_us = sb_mono_us();
  for (size_t i = 0; i < n; i++) {
    uint32_t rtt;
    if (blocks[i].ssrc != SSRC_H264) continue;
    if (!rtcp_rtt_sample(&pc->sr_hist, blocks[i].lsr, blocks[i].dlsr, now_us, &rtt)) continue;
    atomic_store(&pc->rtt_us, rtt);
    atomic_store(&pc->rtt_valid, 1);
  }
}

/* Transport-layer FB; fmt 1 = Generic NACK -> RTX retransmits. */
static void peer_connection_walk_nack(void* ctx, const uint8_t* pkt, size_t len) {
  peer_connection_handle_nack((PeerConnection*)ctx, pkt, len);
}

static void peer_connection_walk_twcc(void* ctx, const uint8_t* pkt, size_t len) {
  peer_connection_handle_twcc((PeerConnection*)ctx, pkt, len);
}

/* PLI (1) / FIR (4): request a keyframe. */
static void peer_connection_walk_keyframe(void* ctx) {
  PeerConnection* pc = (PeerConnection*)ctx;
  LOGD("RTCP_PSFB keyframe request");
  pthread_mutex_lock(&pc->rtx_mtx);
  rtx_stats_on_pli(&pc->rtx_st);
  pthread_mutex_unlock(&pc->rtx_mtx);
  if (pc->config.on_request_keyframe) pc->config.on_request_keyframe(pc->config.user_data);
}

static void peer_connection_incoming_rtcp(PeerConnection* pc, uint8_t* buf, size_t len) {
  static const rtcp_walk_ops ops = {
      .receiver_report = peer_connection_walk_rr,
      .nack = peer_connection_walk_nack,
      .twcc = peer_connection_walk_twcc,
      .keyframe_request = peer_connection_walk_keyframe,
  };
  rtcp_walk_result res = rtcp_walk(buf, len, &ops, pc);
  if (res.status != RTCP_WALK_OK) LOGD("rtcp: compound stopped after %zu packets (status %d)", res.packets, (int)res.status);
}

int peer_connection_rtx_stats_drain(PeerConnection* pc, rtx_stats_snapshot* out) {
  if (!pc || !out) return -1;
  pthread_mutex_lock(&pc->rtx_mtx);
  *out = rtx_stats_drain(&pc->rtx_st);
  out->hist_oldest_ms = rtx_history_oldest_age_ms(&pc->rtx_hist, rtx_now_ms());
  pthread_mutex_unlock(&pc->rtx_mtx);
  return 0;
}

int peer_connection_rtt_ms(PeerConnection* pc, uint32_t* out) {
  if (!pc || !out || !atomic_load(&pc->rtt_valid)) return -1;
  uint32_t us = atomic_load(&pc->rtt_us);
  *out = (us + 999u) / 1000u;
  return 0;
}

const char* peer_connection_state_to_string(PeerConnectionState state) {
  switch (state) {
    case PEER_CONNECTION_NEW:
      return "new";
    case PEER_CONNECTION_CHECKING:
      return "checking";
    case PEER_CONNECTION_CONNECTED:
      return "connected";
    case PEER_CONNECTION_COMPLETED:
      return "completed";
    case PEER_CONNECTION_FAILED:
      return "failed";
    case PEER_CONNECTION_CLOSED:
      return "closed";
    case PEER_CONNECTION_DISCONNECTED:
      return "disconnected";
    default:
      return "unknown";
  }
}

PeerConnectionState peer_connection_get_state(PeerConnection* pc) {
  return pc->state;
}

/* Milliseconds since the last STUN proof of liveness from the peer (RFC 7675):
 * an inbound binding request, or a response to one of our consent checks —
 * distinct from the PC state machine (which can sit in COMPLETED after a peer
 * has silently gone). Returns UINT64_MAX if there has been none. Higher-level
 * watchdogs use this to tell a live-but-signalling-quiet stream from a dead
 * peer. The clock (ports_get_epoch_time, uint32 ms, wrap-correct for deltas)
 * stays internal to libpeer. */
uint64_t peer_connection_get_last_stun_rx_age_ms(PeerConnection* pc) {
  uint32_t age;
  if (agent_liveness_age_ms(&pc->agent, ports_get_epoch_time(), &age) != 0) return UINT64_MAX;
  return (uint64_t)age;
}

void peer_connection_get_session_diag(PeerConnection* pc, char* buf, size_t len) {
  if (!pc || !buf || len == 0) return;
  char local[ADDRSTRLEN + 8] = "-";
  int ltype = -1, rtype = -1;
  IceCandidatePair* sp = pc->agent.selected_pair;
  if (sp && sp->local) {
    addr_to_string_with_port(&sp->local->addr, local, sizeof(local));
    ltype = (int)sp->local->type;
  }
  if (sp && sp->remote) rtype = (int)sp->remote->type;
  uint32_t peak_pkts = 0, peak_bytes = 0;
  udp_socket_take_peak(&pc->agent.udp_sockets[0], &peak_pkts, &peak_bytes);
  snprintf(buf, len,
      "state=%d sctp=%d stunAgeMs=%llu consentSent=%u inData=%u inStun=%u ncFloods=%u pair=%s ltype=%d rtype=%d iface=%s sockPeak10ms=%upkt/%uB",
      (int)pc->state, sctp_is_connected(&pc->sctp),
      (unsigned long long)peer_connection_get_last_stun_rx_age_ms(pc),
      pc->agent.consent_sent_total, pc->in_data_pkts, pc->in_stun_pkts, pc->sctp_nc_logs,
      local, ltype, rtype, pc->config.bind_iface[0] ? pc->config.bind_iface : "-", peak_pkts, peak_bytes);
}

void peer_connection_get_diag(PeerConnection* pc, PeerConnectionDiag* out) {
  if (!pc || !out) return;
  out->turn_alloc_ok = pc->agent.turn_alloc_ok;
  out->turn_alloc_rejected = pc->agent.turn_alloc_rejected;
  out->mdns_resolved = pc->agent.mdns_resolved;
  out->mdns_queued = pc->agent.mdns_queued;
  out->mdns_timed_out = pc->agent.mdns_timed_out;
  out->mdns_pending = (uint32_t)agent_mdns_pending(&pc->agent);
  out->remote_end_of_candidates = pc->agent.remote_end_of_candidates;
  out->candidate_pairs = (uint32_t)pc->agent.candidate_pairs_num;
  out->ice_failure = pc->ice_failure;
  out->selected_remote_type = pc->agent.selected_remote_type;
  out->dtls_complete_ms = pc->dtls_complete_ms;
}

void* peer_connection_get_sctp(PeerConnection* pc) {
  return &pc->sctp;
}

/* ── Probe sender ─────────────────────────────────────────────────────────── */

#define PROBE_MIN_BPS 64000u
/* The probe thread sleeps in slices this long at most, so a stop request or a
 * cluster ended by media is noticed within one slice. */
#define PROBE_MAX_SLEEP_US 10000u

/* Padding-only packets ride the RTX SSRC when RTX was negotiated; otherwise
 * the video SSRC, drawing from the media sequence space. */
static int peer_connection_probe_uses_rtx(PeerConnection* pc) {
  return pc->config.rtx && pc->rtx_hist.slots &&
         (pc->rtx_codecs & (1u << atomic_load(&pc->cur_video_codec)));
}

static void peer_connection_probe_send_one(PeerConnection* pc) {
  uint8_t buf[TWCC_PADDING_PACKET_SIZE + 64];
  uint8_t pt;
  uint32_t ssrc;
  uint16_t seq = 0; /* the video SSRC's seq is written under send_mtx below */
  int rtx = peer_connection_probe_uses_rtx(pc);
  if (rtx) {
    pt = (uint8_t)rtp_rtx_pt(rtp_video_pt(atomic_load(&pc->cur_video_codec)), pc->video_dual);
    ssrc = RTX_SSRC;
    pthread_mutex_lock(&pc->rtx_mtx);
    seq = pc->rtx_seq++;
    pthread_mutex_unlock(&pc->rtx_mtx);
  } else {
    pt = (uint8_t)rtp_video_pt(atomic_load(&pc->cur_video_codec));
    ssrc = pc->vrtp_encoder.ssrc;
  }
  size_t size = twcc_build_padding_packet(buf, sizeof(buf), pt, ssrc, seq, pc->last_rtp_ts, pc->twcc_ext_id);
  if (size == 0) return;

  pthread_mutex_lock(&pc->send_mtx);
  if (!rtx) send_seq_write(&pc->video_seq, buf);
  peer_connection_twcc_stamp(pc, buf, size);
  int prot_len = (int)size;
  if (dtls_srtp_encrypt_rtp_packet(&pc->dtls_srtp, buf, &prot_len) == 0)
    agent_send(&pc->agent, buf, (size_t)prot_len);
  pthread_mutex_unlock(&pc->send_mtx);
}

/* Wait until `wake_us` (sender monotonic clock) in slices, or until stopped. */
static void peer_connection_probe_sleep_until(PeerConnection* pc, uint64_t wake_us) {
  for (;;) {
    uint64_t now = sb_mono_us();
    if (atomic_load(&pc->probe_stop) || now >= wake_us) return;
    uint64_t span = wake_us - now;
    if (span > PROBE_MAX_SLEEP_US) span = PROBE_MAX_SLEEP_US;
    struct timespec ts = {.tv_sec = 0, .tv_nsec = (long)(span * 1000u)};
    nanosleep(&ts, NULL);
  }
}

/* The probe thread: advance the cluster schedule under send_mtx, send the
 * padding it asks for (each packet takes send_mtx on its own), sleep OUTSIDE
 * the lock until the next due time. */
static void* peer_connection_probe_main(void* arg) {
  PeerConnection* pc = (PeerConnection*)arg;
  while (!atomic_load(&pc->probe_stop)) {
    pthread_mutex_lock(&pc->probe_mtx);
    pc->probe_kick = 0;
    pthread_mutex_unlock(&pc->probe_mtx);

    pthread_mutex_lock(&pc->send_mtx);
    int connected = pc->state == PEER_CONNECTION_COMPLETED;
    if (!connected) twcc_sender_probe_cancel(&pc->twcc_tx);
    twcc_probe_step step = twcc_sender_probe_step(&pc->twcc_tx, sb_mono_us());
    pthread_mutex_unlock(&pc->send_mtx);

    for (uint32_t i = 0; i < step.packets && !atomic_load(&pc->probe_stop); i++)
      peer_connection_probe_send_one(pc);

    if (step.wake_us != 0) {
      peer_connection_probe_sleep_until(pc, step.wake_us);
      continue;
    }
    pthread_mutex_lock(&pc->probe_mtx);
    while (!atomic_load(&pc->probe_stop) && !pc->probe_kick)
      pthread_cond_wait(&pc->probe_cv, &pc->probe_mtx);
    pthread_mutex_unlock(&pc->probe_mtx);
  }
  return NULL;
}

int peer_connection_send_probe(PeerConnection* pc, uint16_t cluster_id, uint32_t bps, uint32_t min_bytes, uint32_t min_packets, uint32_t min_duration_ms) {
  if (!pc || bps < PROBE_MIN_BPS || (min_bytes == 0 && min_packets == 0 && min_duration_ms == 0)) return PEER_PROBE_ERR_ARGS;
  if (!peer_connection_twcc_on(pc)) return PEER_PROBE_ERR_NO_TRANSPORT_CC;
  if (pc->state != PEER_CONNECTION_COMPLETED) return PEER_PROBE_ERR_NOT_CONNECTED;
  /* Padding on the video SSRC would interleave with FEC's consecutive-seq
   * groups and corrupt recovery. */
  if (pc->config.fec && !peer_connection_probe_uses_rtx(pc)) return PEER_PROBE_ERR_UNSUPPORTED;

  pthread_mutex_lock(&pc->probe_mtx);
  if (!pc->probe_thread_started) {
    if (pthread_create(&pc->probe_thread, NULL, peer_connection_probe_main, pc) != 0) {
      pthread_mutex_unlock(&pc->probe_mtx);
      LOGE("probe thread start failed");
      return PEER_PROBE_ERR_THREAD;
    }
    pc->probe_thread_started = 1;
  }
  pthread_mutex_unlock(&pc->probe_mtx);

  twcc_probe_req req = {cluster_id, bps, min_bytes, min_packets, min_duration_ms};
  pthread_mutex_lock(&pc->send_mtx);
  twcc_sender_probe_enqueue(&pc->twcc_tx, &req, sb_mono_us());
  pthread_mutex_unlock(&pc->send_mtx);

  pthread_mutex_lock(&pc->probe_mtx);
  pc->probe_kick = 1;
  pthread_cond_signal(&pc->probe_cv);
  pthread_mutex_unlock(&pc->probe_mtx);
  return 0;
}

size_t peer_connection_drain_sent(PeerConnection* pc, twcc_sent_record* out, size_t cap) {
  if (!pc || !out || !peer_connection_twcc_on(pc)) return 0;
  pthread_mutex_lock(&pc->send_mtx);
  size_t n = twcc_sender_drain(&pc->twcc_tx, out, cap);
  pthread_mutex_unlock(&pc->send_mtx);
  return n;
}

size_t peer_connection_drain_probe_events(PeerConnection* pc, twcc_probe_event* out, size_t cap) {
  if (!pc || !out || !peer_connection_twcc_on(pc)) return 0;
  pthread_mutex_lock(&pc->send_mtx);
  size_t n = twcc_sender_drain_probe_events(&pc->twcc_tx, out, cap);
  pthread_mutex_unlock(&pc->send_mtx);
  return n;
}

uint64_t peer_connection_sent_dropped(PeerConnection* pc) {
  if (!pc || !peer_connection_twcc_on(pc)) return 0;
  pthread_mutex_lock(&pc->send_mtx);
  uint64_t n = twcc_sender_dropped(&pc->twcc_tx);
  pthread_mutex_unlock(&pc->send_mtx);
  return n;
}

/* The pair libpeer sends on is the agent's nominated pair (agent_send). */
int peer_connection_selected_pair(PeerConnection* pc, peer_pair_info* out) {
  if (!pc || !out) return -1;
  peer_pair_info_from_pair(pc->agent.nominated_pair, out);
  return out->valid ? 0 : -1;
}

uint32_t peer_connection_pair_generation(PeerConnection* pc) {
  peer_pair_info cur;
  peer_pair_info_from_pair(pc->agent.nominated_pair, &cur);
  return peer_pair_tracker_update(&pc->pair_tracker, &cur);
}


/* ── Receive path (viewer) ────────────────────────────────────────────────────
 * Reorder -> depacketize -> access unit, with NACK, PLI and receiver reports. The
 * decisions live in rx_reorder.c / rx_feedback.c (pure); this glue owns the clock, the
 * decoder and the encrypted send. */
#define RX_NACK_MIN_AGE_MS 20
#define RX_PLI_MIN_INTERVAL_MS 500
#define RX_RR_INTERVAL_MS 1000
#define RX_TWCC_INTERVAL_MS 50
#define RX_LOCAL_SSRC 0x50454431u
#define RX_RTCP_MAX 128

typedef struct RxPath {
  RxReorder reorder;
  RxNack nack;
  RxPli pli;
  RxStats stats;
  RxTwcc twcc;
  int has_twcc;          /* the offer carries the transport-wide sequence extension and its feedback request */
  uint8_t twcc_id;
  int has_pd_ext;        /* the offer carries the playout-delay extension */
  uint8_t pd_id;
  int has_pd_min;        /* a media packet has carried it */
  uint32_t pd_min_ms;    /* its latest minimum */
  uint64_t last_twcc_ms;
  uint32_t dropped_seen; /* decoder's dropped access units already turned into a PLI */
  char* offer;           /* the remote offer; NULL until one is set */
  int has_media_pt;      /* the offered payload type of the configured codec */
  uint8_t media_pt;
  int has_rtx;           /* the offer pairs an RTX payload type with media_pt (fmtp apt) */
  uint8_t rtx_pt;
  int has_rtx_ssrc;      /* ssrc-group:FID names the RTX stream's SSRC */
  uint32_t rtx_ssrc;
  int clock_driven;      /* test-only: clock_ms is the clock */
  uint64_t clock_ms;
  peer_rtcp_tap_fn rtcp_tap; /* test-only: receives each protected RTCP packet instead of the wire */
  void* rtcp_tap_ctx;
} RxPath;

/* Milliseconds on the monotonic clock; a test drives its own (peer_connection_test_receive). */
static uint64_t rx_now_ms(const PeerConnection* pc) {
  return pc->rx->clock_driven ? pc->rx->clock_ms : sb_mono_us() / 1000u;
}

/* The rtpmap encoding of a configured audio codec; NULL when none is configured. */
static const char* rx_audio_rtpmap(MediaCodec c) {
  switch (c) {
    case CODEC_OPUS: return "opus/48000";
    case CODEC_PCMA: return "PCMA/8000";
    case CODEC_PCMU: return "PCMU/8000";
    default: return NULL;
  }
}

static SdpVideoCodec rx_sdp_codec(MediaCodec c) { return c == CODEC_H265 ? SDP_VIDEO_H265 : SDP_VIDEO_H264; }

/* Protect and send one RTCP packet. 0 when it left (or reached the tap); -1 when the transport
 * is not ready, the packet is too large, or protection failed (nothing is sent then). */
static int rx_send_rtcp(PeerConnection* pc, const uint8_t* pkt, size_t len) {
  uint8_t buf[RX_RTCP_MAX + SRTP_MAX_TRAILER_LEN + 4];
  if (len > RX_RTCP_MAX) return -1;
  memcpy(buf, pkt, len);
  int n = (int)len;
  int rc = -1;
  pthread_mutex_lock(&pc->send_mtx);
  if (pc->state == PEER_CONNECTION_COMPLETED && dtls_srtp_encrypt_rctp_packet(&pc->dtls_srtp, buf, &n) == 0) {
    if (pc->rx && pc->rx->rtcp_tap) {
      pc->rx->rtcp_tap(pc->rx->rtcp_tap_ctx, buf, (size_t)n);
      rc = 0;
    } else {
      rc = agent_send(&pc->agent, buf, (size_t)n) > 0 ? 0 : -1;
    }
  }
  pthread_mutex_unlock(&pc->send_mtx);
  return rc;
}

static void rx_note_drops(PeerConnection* pc);

static void rx_on_au(const uint8_t* annexb, size_t len, uint32_t ts, int is_key, int discontinuity, void* user) {
  PeerConnection* pc = (PeerConnection*)user;
  rx_note_drops(pc); /* what was dropped before this unit is accounted first: a complete keyframe then ends the request */
  if (is_key) rx_pli_on_keyframe(&pc->rx->pli);
  pc->config.onvideoau(pc->config.video_codec, annexb, len, ts, is_key, discontinuity, pc->config.user_data);
}

/* Data that never arrives complete: the decoder's dropped access units arm the PLI. */
static void rx_note_drops(PeerConnection* pc) {
  uint32_t dropped = rtp_decoder_dropped_aus(&pc->vrtp_decoder);
  if (dropped != pc->rx->dropped_seen) {
    pc->rx->dropped_seen = dropped;
    rx_pli_on_unrepaired_gap(&pc->rx->pli);
  }
}

/* A declared loss: what the decoder holds can no longer complete, and the sender must send a
 * new random-access unit. */
static void rx_declare_loss(PeerConnection* pc) {
  rtp_decoder_discontinuity(&pc->vrtp_decoder);
  rx_pli_on_unrepaired_gap(&pc->rx->pli);
}

/* Release what the reorder buffer will give now. */
static void rx_drain(PeerConnection* pc, uint64_t now_ms) {
  RxReorderPacket p;
  while (rx_reorder_pop(&pc->rx->reorder, now_ms, &p)) {
    if (p.lost_before) rx_declare_loss(pc);
    rtp_decoder_decode(&pc->vrtp_decoder, (uint8_t*)p.data, p.len);
    rx_note_drops(pc);
  }
}

/* A retransmission (RFC 4588: the RTX payload type on the RTX SSRC, OSN + original payload)
 * rebuilt as the original packet: payload type, sequence number and SSRC restored, header
 * extensions and padding kept. 0 on a malformed packet. */
static int rx_unwrap_rtx(PeerConnection* pc, uint8_t* buf, int* len) {
  size_t off, plen;
  if (!rtp_payload_span(buf, (size_t)*len, &off, &plen) || plen < 2) return 0;
  uint16_t osn = (uint16_t)((buf[off] << 8) | buf[off + 1]);
  memmove(buf + off, buf + off + 2, (size_t)*len - off - 2);
  *len -= 2;
  buf[1] = (uint8_t)((buf[1] & 0x80) | pc->rx->media_pt);
  buf[2] = (uint8_t)(osn >> 8);
  buf[3] = (uint8_t)osn;
  buf[8] = (uint8_t)(pc->remote_vssrc >> 24);
  buf[9] = (uint8_t)(pc->remote_vssrc >> 16);
  buf[10] = (uint8_t)(pc->remote_vssrc >> 8);
  buf[11] = (uint8_t)pc->remote_vssrc;
  return 1;
}

/* A video RTP packet (already SRTP-decrypted). */
static void rx_on_rtp(PeerConnection* pc, uint8_t* buf, int len, uint32_t ssrc, uint64_t now_ms) {
  RxPath* rx = pc->rx;
  if (len < 12 || !rx->has_media_pt) return;
  int pt = buf[1] & 0x7F;
  const int media = ssrc == pc->remote_vssrc;
  if (rx->has_twcc && (media || (rx->has_rtx_ssrc && ssrc == rx->rtx_ssrc))) {
    size_t eoff, elen;
    if (twcc_ext_find(buf, (size_t)len, rx->twcc_id, &eoff, &elen) && elen >= 2)
      rx_twcc_on_packet(&rx->twcc, (uint16_t)((buf[eoff] << 8) | buf[eoff + 1]), (int64_t)now_ms * 1000);
  }
  if (media) {
    if (pt != rx->media_pt) return;
  } else if (rx->has_rtx && rx->has_rtx_ssrc && ssrc == rx->rtx_ssrc && pt == rx->rtx_pt) {
    if (!rx_unwrap_rtx(pc, buf, &len)) return;
  } else {
    return;
  }
  uint16_t seq = (uint16_t)((buf[2] << 8) | buf[3]);
  uint32_t ts = ((uint32_t)buf[4] << 24) | ((uint32_t)buf[5] << 16) | ((uint32_t)buf[6] << 8) | buf[7];
  if (media) rx_stats_on_packet(&rx->stats, seq, ts, now_ms);
  if (media && rx->has_pd_ext) {
    size_t poff, plen;
    if (twcc_ext_find(buf, (size_t)len, rx->pd_id, &poff, &plen) && plen >= 3) {
      rx->pd_min_ms = rtp_playout_delay_min_ms(buf + poff);
      rx->has_pd_min = 1;
    }
  }
  if (rx_reorder_push(&rx->reorder, seq, buf, (size_t)len, now_ms) == RX_REORDER_RESYNC) rx_declare_loss(pc);
  rx_drain(pc, now_ms);
}

typedef struct {
  PeerConnection* pc;
  uint64_t now_ms;
} RxRtcpCtx;

/* Only the video sender's Sender Report feeds the receiver report's LSR/DLSR. */
static void rx_on_sender_report(void* ctx, uint32_t sender_ssrc, uint32_t ntp_hi, uint32_t ntp_lo) {
  RxRtcpCtx* c = (RxRtcpCtx*)ctx;
  if (sender_ssrc == c->pc->remote_vssrc) rx_stats_on_sender_report(&c->pc->rx->stats, ntp_hi, ntp_lo, c->now_ms);
}

static void rx_on_rtcp(PeerConnection* pc, const uint8_t* buf, int len, uint64_t now_ms) {
  static const rtcp_walk_ops ops = {.sender_report = rx_on_sender_report};
  RxRtcpCtx ctx = {pc, now_ms};
  rtcp_walk(buf, (size_t)len, &ops, &ctx);
}

static void rx_tick(PeerConnection* pc, uint64_t now_ms) {
  RxPath* rx = pc->rx;
  rx_drain(pc, now_ms);
  uint32_t missing[RX_REORDER_SLOTS];
  size_t m = rx_reorder_missing(&rx->reorder, now_ms, RX_NACK_MIN_AGE_MS, missing, RX_REORDER_SLOTS);
  uint8_t pkt[RX_RTCP_MAX];
  if (m) {
    size_t n = rx_nack_build(&rx->nack, RX_LOCAL_SSRC, pc->remote_vssrc, missing, m, pkt, sizeof(pkt));
    if (n) rx_send_rtcp(pc, pkt, n);
  }
  if (rx_pli_due(&rx->pli, now_ms)) {
    size_t n = rx_pli_build(RX_LOCAL_SSRC, pc->remote_vssrc, pkt, sizeof(pkt));
    rx_send_rtcp(pc, pkt, n);
  }
  if (rx->has_twcc && rx_twcc_pending(&rx->twcc) && now_ms - rx->last_twcc_ms >= RX_TWCC_INTERVAL_MS) {
    uint8_t fb[RX_RTCP_MAX];
    size_t n = rx_twcc_build(&rx->twcc, RX_LOCAL_SSRC, pc->remote_vssrc, fb, sizeof(fb));
    if (n) {
      rx->last_twcc_ms = now_ms;
      rx_send_rtcp(pc, fb, n);
    }
  }
  if (rx_rr_due(&rx->stats, now_ms, RX_RR_INTERVAL_MS)) {
    size_t n = rx_rr_build(&rx->stats, RX_LOCAL_SSRC, pc->remote_vssrc, now_ms, pkt, sizeof(pkt));
    if (n) rx_send_rtcp(pc, pkt, n);
  }
}

/* What the receiver needs from the remote's offer: the payload type of the configured codec,
 * its RTX pair and the RTX SSRC, and the media SSRC. */
static void rx_negotiate(PeerConnection* pc, const char* sdp) {
  RxPath* rx = pc->rx;
  SdpVideoOffer o;
  sdp_parse_video_offer(sdp, &o);
  rx->has_media_pt = sdp_offer_media_pt(&o, rx_sdp_codec(pc->config.video_codec), &rx->media_pt);
  rx->has_rtx = rx->has_media_pt && sdp_offer_rtx_pt(&o, rx->media_pt, &rx->rtx_pt);
  rx->has_rtx_ssrc = o.has_rtx_ssrc;
  rx->rtx_ssrc = o.rtx_ssrc;
  rx->has_twcc = rx->has_media_pt && sdp_find_extmap_id(sdp, TWCC_EXTMAP_URI, &rx->twcc_id) &&
                 strstr(sdp, " transport-cc") != NULL;
  rx->has_pd_ext = rx->has_media_pt && sdp_find_extmap_id(sdp, RTP_PLAYOUT_DELAY_URI, &rx->pd_id);
}

int peer_connection_rx_playout_delay_min(PeerConnection* pc, uint32_t* min_ms) {
  if (!pc || !pc->rx || !pc->rx->has_pd_min) return 0;
  *min_ms = pc->rx->pd_min_ms;
  return 1;
}

static void rx_path_destroy(PeerConnection* pc) {
  if (!pc->rx) return;
  rx_reorder_deinit(&pc->rx->reorder);
  free(pc->rx->offer);
  free(pc->rx);
  pc->rx = NULL;
}

/* Test-only seams: real SRTP sessions on both directions, with the protected RTCP the receiver
 * sends handed to `tap`; and one wire packet (SRTP or SRTCP) fed through the loop's media
 * dispatch. */
int peer_connection_test_open_receive(PeerConnection* pc, const uint8_t in_key[30], const uint8_t out_key[30],
                                      int outbound_cannot_protect, peer_rtcp_tap_fn tap, void* ctx) {
  if (!pc || !pc->rx) return -1;
  DtlsSrtp* d = &pc->dtls_srtp;
  memset(&d->remote_policy, 0, sizeof(d->remote_policy));
  srtp_crypto_policy_set_rtp_default(&d->remote_policy.rtp);
  srtp_crypto_policy_set_rtcp_default(&d->remote_policy.rtcp);
  memcpy(d->remote_policy_key, in_key, sizeof(d->remote_policy_key));
  d->remote_policy.ssrc.type = ssrc_any_inbound;
  d->remote_policy.key = d->remote_policy_key;
  if (srtp_create(&d->srtp_in, &d->remote_policy) != srtp_err_status_ok) return -1;
  memset(&d->local_policy, 0, sizeof(d->local_policy));
  srtp_crypto_policy_set_rtp_default(&d->local_policy.rtp);
  srtp_crypto_policy_set_rtcp_default(&d->local_policy.rtcp);
  memcpy(d->local_policy_key, out_key, sizeof(d->local_policy_key));
  d->local_policy.ssrc.type = ssrc_any_outbound;
  if (outbound_cannot_protect) { /* a session with a stream for another SSRC: protecting ours fails */
    d->local_policy.ssrc.type = ssrc_specific;
    d->local_policy.ssrc.value = RX_LOCAL_SSRC + 1;
  }
  d->local_policy.key = d->local_policy_key;
  if (srtp_create(&d->srtp_out, &d->local_policy) != srtp_err_status_ok) return -1;
  d->state = DTLS_SRTP_STATE_CONNECTED;
  pc->rx->rtcp_tap = tap;
  pc->rx->rtcp_tap_ctx = ctx;
  pc->state = PEER_CONNECTION_COMPLETED;
  return 0;
}

PeerConnection* peer_connection_create(PeerConfiguration* config) {
  PeerConnection* pc = calloc(1, sizeof(PeerConnection));
  if (!pc) {
    return NULL;
  }

  /* Allocate per-connection DTLS fragment reassembly state */
  pc->frag_state = calloc(1, sizeof(dtls_fragment_state_t));
  if (!pc->frag_state) {
    free(pc);
    return NULL;
  }

  memcpy(&pc->config, config, sizeof(PeerConfiguration));

  /* Send pacer initial rate (0 = off); see PeerConfiguration.pacer_bps. */
  pc->pacer_bps = pc->config.pacer_bps;

  /* RTX: history ring + lock (skipped entirely when disabled). */
  pthread_mutex_init(&pc->rtx_mtx, NULL);
  rtx_stats_init(&pc->rtx_st);
  pthread_mutex_init(&pc->send_mtx, NULL);
  pthread_mutex_init(&pc->probe_mtx, NULL);
  pthread_cond_init(&pc->probe_cv, NULL);
  pthread_cond_init(&pc->rtx_cv, NULL);
  pacer_shared_init(&pc->pacer);
  if (pc->config.rtx) {
    if (rtx_history_init(&pc->rtx_hist, RTX_HISTORY_INITIAL_SLOTS, RTX_HISTORY_MAX_SLOTS) != 0)
      LOGW("rtx history alloc failed - retransmissions disabled for this peer");
    else if (rtx_queue_init(&pc->rtx_q, RTX_QUEUE_SLOTS) != 0) {
      LOGW("rtx queue alloc failed - retransmissions disabled for this peer");
      rtx_history_free(&pc->rtx_hist);
    }
  }

  /* Propagate the optional interface pin into the agent BEFORE agent_create so
   * the UDP sockets are SO_BINDTODEVICE-bound at open time. */
  memcpy(pc->agent.bind_iface, pc->config.bind_iface, sizeof(pc->agent.bind_iface));
  pc->agent.path_policy = pc->config.path_policy;

  /* Propagate the optional fixed media port (0 = ephemeral). */
  pc->agent.media_port = pc->config.media_port;

  agent_create(&pc->agent);

  memset(&pc->sctp, 0, sizeof(pc->sctp));

  if (pc->config.audio_codec) {
    rtp_encoder_init(&pc->artp_encoder, pc->config.audio_codec,
                     peer_connection_outgoing_rtp_packet, (void*)pc);

    rtp_decoder_init(&pc->artp_decoder, pc->config.audio_codec, NULL, pc->config.user_data);
    pc->artp_decoder.on_audio_packet = pc->config.onaudiotrack;
  }

  if (pc->config.video_codec) {
    /* Both codecs are offered when a second one is configured and FEC is off (RED/ULPFEC
     * have no dual variant); the offer is the set until the answer narrows it. */
    pc->video_dual = pc->config.video_codec_alt != CODEC_NONE && !pc->config.fec ? 1 : 0;
    pc->video_negotiated = (uint8_t)(1u << pc->config.video_codec);
    if (pc->video_dual) pc->video_negotiated |= (uint8_t)(1u << pc->config.video_codec_alt);
    atomic_store(&pc->cur_video_codec, (int)pc->config.video_codec);
    rtp_encoder_init(&pc->vrtp_encoder, pc->config.video_codec,
                     peer_connection_outgoing_rtp_packet, (void*)pc);

    rtp_decoder_init(&pc->vrtp_decoder, pc->config.video_codec,
                     pc->config.onvideotrack, pc->config.user_data);
    if (pc->config.onvideoau) {
      pc->rx = (RxPath*)calloc(1, sizeof(RxPath));
      if (!pc->rx || pc->config.rx_reorder_bound_ms == 0) {
        peer_connection_destroy(pc);
        return NULL;
      }
      rx_reorder_init(&pc->rx->reorder, pc->config.rx_reorder_bound_ms);
      rx_nack_init(&pc->rx->nack);
      rx_pli_init(&pc->rx->pli, RX_PLI_MIN_INTERVAL_MS);
      rx_stats_init(&pc->rx->stats, 90000);
      rx_twcc_init(&pc->rx->twcc);
      if (rtp_decoder_set_au_sink(&pc->vrtp_decoder, rx_on_au, pc) != 0 || !rtp_decoder_ok(&pc->vrtp_decoder)) {
        peer_connection_destroy(pc);
        return NULL;
      }
    }
  }

  return pc;
}

void peer_connection_destroy(PeerConnection* pc) {
  if (pc) {
    if (pc->probe_thread_started) {
      pthread_mutex_lock(&pc->probe_mtx);
      atomic_store(&pc->probe_stop, 1);
      pthread_cond_signal(&pc->probe_cv);
      pthread_mutex_unlock(&pc->probe_mtx);
      pthread_join(pc->probe_thread, NULL);
    }
    if (pc->rtx_thread_started) {
      pthread_mutex_lock(&pc->rtx_mtx);
      atomic_store(&pc->rtx_stop, 1);
      pthread_cond_signal(&pc->rtx_cv);
      pthread_mutex_unlock(&pc->rtx_mtx);
      pthread_join(pc->rtx_thread, NULL);
    }
    sctp_destroy_association(&pc->sctp);
    dtls_srtp_deinit(&pc->dtls_srtp);
    agent_destroy(&pc->agent);
    rtp_decoder_deinit(&pc->vrtp_decoder);
    rtp_decoder_deinit(&pc->artp_decoder);
    rx_path_destroy(pc);
    if (pc->frag_state) {
      free(pc->frag_state);
    }
    rtx_queue_free(&pc->rtx_q);
    rtx_history_free(&pc->rtx_hist);
    twcc_sender_deinit(&pc->twcc_tx);
    pthread_mutex_destroy(&pc->rtx_mtx);
    pthread_mutex_destroy(&pc->send_mtx);
    pthread_mutex_destroy(&pc->probe_mtx);
    pthread_cond_destroy(&pc->probe_cv);
    pthread_cond_destroy(&pc->rtx_cv);
    pacer_shared_destroy(&pc->pacer);
    free(pc);
    pc = NULL;
  }
}

void peer_connection_close(PeerConnection* pc) {
  pc->state = PEER_CONNECTION_CLOSED;
}

int peer_connection_send_audio(PeerConnection* pc, const uint8_t* buf, size_t len) {
  if (pc->state != PEER_CONNECTION_COMPLETED) {
    // LOGE("dtls_srtp not connected");
    return -1;
  }
  /* Audio timestamps come from the encoder's sample counter — capture_time_ns
   * is ignored for audio codecs. Pass 0 for clarity.                         */
  return rtp_encoder_encode(&pc->artp_encoder, buf, len, 0);
}

void peer_connection_mark_stream_switch(PeerConnection* pc) {
  rtp_video_clock_switch(&pc->video_clock);
}

int peer_connection_send_video(PeerConnection* pc, MediaCodec codec, int key, const uint8_t* buf, size_t len, uint64_t capture_time_ns, uint64_t queue_limit_ns) {
  if (pc->state != PEER_CONNECTION_COMPLETED) {
    return -1;
  }
  if (!(pc->video_negotiated & (1u << codec))) {
    return -1;
  }
  if ((int)codec != atomic_load(&pc->cur_video_codec)) {
    /* The codec changes between access units and only at a keyframe: a frame of another
     * codec that is not one is dropped, so a packet of one codec never carries the other's
     * payload type mid-frame or ahead of its parameter sets. */
    if (!key) return 0;
    rtp_encoder_set_video_codec(&pc->vrtp_encoder, codec);
    atomic_store(&pc->cur_video_codec, (int)codec);
  }
  /* A frame captured earlier than the last one sent on this pc (a join's keyframe
   * after frames already sent) is rebased onto the stream's clock: the RTP timestamp,
   * abs-capture-time and SR below all derive from the rebased time, so none of them
   * steps back. */
  if (key) pc->au_abandoned = 0;
  else if (pc->au_abandoned) return 0; /* its reference never left: the viewer recovers at a keyframe */
  capture_time_ns = rtp_video_clock_map(&pc->video_clock, capture_time_ns);
  /* Derive the frame's capture WALL-CLOCK (→ abs-capture-time) and refresh the
   * SR reference pair. capture_time_ns is the frame's timestamp; on a real
   * sensor it is CLOCK_MONOTONIC, so latency = (mono_now − capture) is a small
   * positive number and capture_realtime = now − latency is exact; a rebased
   * frame sits slightly ahead of the clock, a small negative latency, which keeps
   * the NTP on the same rebased line. Some sources
   * (notably the emulator) stamp frames with a synthetic stream-relative clock
   * that is NOT comparable to CLOCK_MONOTONIC; an implausible latency detects
   * that and we fall back to "captured ≈ now" (a valid wall-clock; g2g then
   * omits only the small capture→send delay). Without this guard a foreign
   * clock produces a years-off NTP and the browser computes nonsense g2g. */
  {
    struct timespec rt, mono;
    clock_gettime(CLOCK_REALTIME,  &rt);
    clock_gettime(CLOCK_MONOTONIC, &mono);
    int64_t rt_ns   = (int64_t)rt.tv_sec   * 1000000000LL + rt.tv_nsec;
    int64_t mono_ns = (int64_t)mono.tv_sec * 1000000000LL + mono.tv_nsec;
    int64_t latency_ns = mono_ns - (int64_t)capture_time_ns;
    int64_t capture_realtime_ns = (latency_ns > -5000000000LL && latency_ns < 5000000000LL)
                                    ? rt_ns - latency_ns
                                    : rt_ns;
    pc->cur_frame_capture_ntp = unix_ns_to_ntp((uint64_t)capture_realtime_ns);
    /* SR reference: this frame's on-wire RTP timestamp paired with its capture
     * NTP — a true (RTP, NTP) point in the wire timebase, consistent with both
     * the per-packet RTP timestamps and abs-capture-time. */
    pc->sr_ref_rtp = rtp_timestamp_from_ns(capture_time_ns, 90000);
    pc->sr_ref_ntp = pc->cur_frame_capture_ntp;
  }
  /* TEMP INSTRUMENT (send_ms decomposition): reset the per-thread segment
   * accumulators, run the send, and if it was slow log where the time went. */
  sb_pace_ns = sb_lockwait_ns = sb_srtp_ns = sb_send_ns = 0;
  sb_pkts = 0;
  uint64_t sv_t0 = sb_mono_ns();
  /* The frame's bytes are the pacer's backlog; packet headers and the SRTP
   * trailer add ~3% on top, counted as the packets leave. */
  pc->pace_queue_bytes = (uint64_t)len + len / 32;
  pc->pace_queue_start_ns = sv_t0;
  pc->pace_queue_limit_ns = queue_limit_ns;
  int rc = rtp_encoder_encode(&pc->vrtp_encoder, buf, len, capture_time_ns);
  uint64_t total_ms = (sb_mono_ns() - sv_t0) / 1000000ull;
  if (total_ms >= 30) {
    LOGD("sendbreak len=%zu pkts=%d total_ms=%llu pace_ms=%llu lockwait_ms=%llu srtp_ms=%llu sock_ms=%llu",
         len, sb_pkts, (unsigned long long)total_ms,
         (unsigned long long)(sb_pace_ns / 1000000ull),
         (unsigned long long)(sb_lockwait_ns / 1000000ull),
         (unsigned long long)(sb_srtp_ns / 1000000ull),
         (unsigned long long)(sb_send_ns / 1000000ull));
  }
  return rc;
}

int peer_connection_datachannel_send(PeerConnection* pc, char* message, size_t len) {
  return peer_connection_datachannel_send_sid(pc, message, len, 0);
}

int peer_connection_datachannel_send_sid(PeerConnection* pc, char* message, size_t len, uint16_t sid) {
  if (!sctp_is_connected(&pc->sctp)) {
    if ((pc->sctp_nc_logs++ % 500) == 0)   /* rate-limit: don't roll the log buffer */
      LOGE("sctp not connected a=%p (x%u)", (void*)&pc->sctp, pc->sctp_nc_logs);
    return -1;
  }
  if (pc->config.datachannel == DATA_CHANNEL_STRING)
    return sctp_outgoing_data(&pc->sctp, message, len, PPID_STRING, sid);
  else
    return sctp_outgoing_data(&pc->sctp, message, len, PPID_BINARY, sid);
}

int peer_connection_datachannel_send_binary(PeerConnection* pc, const uint8_t* data, size_t len) {
  if (!sctp_is_connected(&pc->sctp)) {
    if ((pc->sctp_nc_logs++ % 500) == 0)   /* rate-limit: don't roll the log buffer */
      LOGE("sctp not connected a=%p (x%u)", (void*)&pc->sctp, pc->sctp_nc_logs);
    return -1;
  }
  /* Always use PPID_BINARY regardless of datachannel config */
  return sctp_outgoing_data(&pc->sctp, (char*)data, len, PPID_BINARY, 0);
}

int peer_connection_create_datachannel(PeerConnection* pc, DecpChannelType channel_type, uint16_t priority, uint32_t reliability_parameter, char* label, char* protocol) {
  return peer_connection_create_datachannel_sid(pc, channel_type, priority, reliability_parameter, label, protocol, 0);
}

int peer_connection_create_datachannel_sid(PeerConnection* pc, DecpChannelType channel_type, uint16_t priority, uint32_t reliability_parameter, char* label, char* protocol, uint16_t sid) {
  int rtrn = -1;

  if (!sctp_is_connected(&pc->sctp)) {
    if ((pc->sctp_nc_logs++ % 500) == 0)   /* rate-limit: don't roll the log buffer */
      LOGE("sctp not connected a=%p (x%u)", (void*)&pc->sctp, pc->sctp_nc_logs);
    return rtrn;
  }

  //  0                   1                   2                   3
  //  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
  // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  // |  Message Type |  Channel Type |            Priority           |
  // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  // |                    Reliability Parameter                      |
  // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  // |         Label Length          |       Protocol Length         |
  // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  // |                                                               |
  // |                             Label                             |
  // |                                                               |
  // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  // |                                                               |
  // |                            Protocol                           |
  // |                                                               |
  // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
  int msg_size = 12 + strlen(label) + strlen(protocol);
  uint16_t priority_big_endian = htons(priority);
  uint32_t reliability_big_endian = ntohl(reliability_parameter);
  uint16_t label_length = htons(strlen(label));
  uint16_t protocol_length = htons(strlen(protocol));
  char* msg = calloc(1, msg_size);
  if (!msg) {
    return rtrn;
  }

  msg[0] = DATA_CHANNEL_OPEN;
  memcpy(msg + 2, &priority_big_endian, sizeof(uint16_t));
  memcpy(msg + 4, &reliability_big_endian, sizeof(uint32_t));
  memcpy(msg + 8, &label_length, sizeof(uint16_t));
  memcpy(msg + 10, &protocol_length, sizeof(uint16_t));
  memcpy(msg + 12, label, strlen(label));
  memcpy(msg + 12 + strlen(label), protocol, strlen(protocol));

  rtrn = sctp_outgoing_data(&pc->sctp, msg, msg_size, PPID_CONTROL, sid);
  free(msg);
  return rtrn;
}

static char* peer_connection_dtls_role_setup_value(DtlsSrtpRole d) {
  return d == DTLS_SRTP_ROLE_SERVER ? "a=setup:passive" : "a=setup:active";
}

/* Advance server-reflexive/relay gathering one non-blocking step and report
 * what it produced: each new candidate, then DONE once every server has
 * answered or given up. Once the connection is up no further path is needed,
 * so the servers still pending are abandoned. */
static void peer_connection_gather_step(PeerConnection* pc) {
  if (!pc->gather_started) return;

  if (pc->state == PEER_CONNECTION_CONNECTED || pc->state == PEER_CONNECTION_COMPLETED) {
    agent_gather_cancel(&pc->agent);
  }

  /* The replies arrive on the agent's socket. Before the answer the loop reads
   * nothing else, and while checking with no pair yet nothing does either; once
   * pairs exist the connectivity check reads it. */
  if (pc->state != PEER_CONNECTION_CHECKING || pc->agent.candidate_pairs_num == 0) {
    agent_gather_recv(&pc->agent);
  }

  agent_gather_poll(&pc->agent, ports_get_epoch_time());

  for (; pc->gather_reported < pc->agent.local_candidates_count; pc->gather_reported++) {
    char line[256];
    line[0] = '\0';
    ice_candidate_to_description(&pc->agent.local_candidates[pc->gather_reported], line, sizeof(line));
    /* The trickle form is the candidate attribute's value: no "a=", no CRLF. */
    char* value = strncmp(line, "a=", 2) == 0 ? line + 2 : line;
    size_t n = strlen(value);
    while (n > 0 && (value[n - 1] == '\r' || value[n - 1] == '\n')) value[--n] = '\0';
    if (pc->ongathering) pc->ongathering(PEER_GATHER_CANDIDATE, value, pc->config.user_data);
  }

  if (!agent_gathering(&pc->agent)) {
    pc->gather_started = 0;
    if (pc->ongathering) pc->ongathering(PEER_GATHER_DONE, NULL, pc->config.user_data);
  }
}

/* One SRTCP packet in agent_buf. A packet that fails to unprotect is dropped before anything
 * reads it. */
static void peer_connection_on_srtcp(PeerConnection* pc) {
  if (dtls_srtp_decrypt_rtcp_packet(&pc->dtls_srtp, pc->agent_buf, &pc->agent_ret) != 0) {
    LOGW("SRTCP unprotect failed; packet dropped");
    return;
  }
  if (pc->rx) rx_on_rtcp(pc, pc->agent_buf, pc->agent_ret, rx_now_ms(pc));
  peer_connection_incoming_rtcp(pc, pc->agent_buf, pc->agent_ret);
}

/* One SRTP packet in agent_buf; an authentication failure drops it before the decoders. */
static void peer_connection_on_srtp(PeerConnection* pc) {
  if (dtls_srtp_decrypt_rtp_packet(&pc->dtls_srtp, pc->agent_buf, &pc->agent_ret) != 0) {
    LOGW("SRTP unprotect failed; packet dropped");
    return;
  }
  uint32_t ssrc = rtp_get_ssrc(pc->agent_buf);
  if (ssrc == pc->remote_assrc) {
    rtp_decoder_decode(&pc->artp_decoder, pc->agent_buf, pc->agent_ret);
  } else if (pc->rx) {
    rx_on_rtp(pc, pc->agent_buf, pc->agent_ret, ssrc, rx_now_ms(pc));
  } else if (ssrc == pc->remote_vssrc) {
    rtp_decoder_decode(&pc->vrtp_decoder, pc->agent_buf, pc->agent_ret);
  }
}

int peer_connection_test_open_srtcp_in(PeerConnection* pc, const uint8_t in_key[30]) {
  if (!pc) return -1;
  DtlsSrtp* d = &pc->dtls_srtp;
  memset(&d->remote_policy, 0, sizeof(d->remote_policy));
  srtp_crypto_policy_set_rtp_default(&d->remote_policy.rtp);
  srtp_crypto_policy_set_rtcp_default(&d->remote_policy.rtcp);
  memcpy(d->remote_policy_key, in_key, sizeof(d->remote_policy_key));
  d->remote_policy.ssrc.type = ssrc_any_inbound;
  d->remote_policy.key = d->remote_policy_key;
  if (srtp_create(&d->srtp_in, &d->remote_policy) != srtp_err_status_ok) return -1;
  /* the outbound session is created too: teardown releases both once the state is CONNECTED */
  memset(&d->local_policy, 0, sizeof(d->local_policy));
  srtp_crypto_policy_set_rtp_default(&d->local_policy.rtp);
  srtp_crypto_policy_set_rtcp_default(&d->local_policy.rtcp);
  memcpy(d->local_policy_key, in_key, sizeof(d->local_policy_key));
  d->local_policy.ssrc.type = ssrc_any_outbound;
  d->local_policy.key = d->local_policy_key;
  if (srtp_create(&d->srtp_out, &d->local_policy) != srtp_err_status_ok) return -1;
  d->state = DTLS_SRTP_STATE_CONNECTED;
  return 0;
}

int peer_connection_remote_video_ssrc(PeerConnection* pc, uint32_t* ssrc) {
  if (!pc || !pc->has_remote_vssrc) return 0;
  *ssrc = pc->remote_vssrc;
  return 1;
}

void peer_connection_test_receive(PeerConnection* pc, const uint8_t* wire, size_t len, uint64_t now_ms) {
  if (!pc || len > sizeof(pc->agent_buf)) return;
  if (!pc->rx) { /* a sender: SRTCP feedback only */
    memcpy(pc->agent_buf, wire, len);
    pc->agent_ret = (int)len;
    if (rtcp_probe(pc->agent_buf, pc->agent_ret)) peer_connection_on_srtcp(pc);
    return;
  }
  pc->rx->clock_driven = 1;
  pc->rx->clock_ms = now_ms;
  memcpy(pc->agent_buf, wire, len);
  pc->agent_ret = (int)len;
  if (rtcp_probe(pc->agent_buf, pc->agent_ret))
    peer_connection_on_srtcp(pc);
  else if (rtp_packet_validate(pc->agent_buf, pc->agent_ret))
    peer_connection_on_srtp(pc);
  rx_tick(pc, now_ms);
}

void peer_connection_test_rx_tick(PeerConnection* pc, uint64_t now_ms) {
  if (!pc || !pc->rx) return;
  pc->rx->clock_driven = 1;
  pc->rx->clock_ms = now_ms;
  rx_tick(pc, now_ms);
}

int peer_connection_loop(PeerConnection* pc) {
  memset(pc->agent_buf, 0, sizeof(pc->agent_buf));
  pc->agent_ret = -1;

  /* Pump async mDNS (.local) candidate resolution — no-op unless the remote
   * offered mDNS-obfuscated candidates that are still resolving. */
  agent_poll_mdns_candidates(&pc->agent);
  peer_connection_gather_step(pc);

  /* Per-iteration — must stay LOGD (like agent_recv/RTCP/DTLS below), else it
   * floods every connected session: the loop runs ~75 Hz per PeerConnection, so
   * on a live device this one INFO line was 64–97% of the whole log buffer,
   * shrinking the retained window to ~1 min and adding sync-log overhead on the
   * Pi 3. State transitions are already logged by STATE_CHANGED. */
  LOGD("peer_connection_loop: state=%d", pc->state);

  if ((pc->state == PEER_CONNECTION_CONNECTED || pc->state == PEER_CONNECTION_COMPLETED) && pc->agent.path_lost) {
    pc->ice_failure = PEER_ICE_FAILURE_PATH_EXCLUDED;
    LOGI("ICE failed: the connected path is excluded by the path policy");
    STATE_CHANGED(pc, PEER_CONNECTION_FAILED);
    return 0;
  }

  switch (pc->state) {
    case PEER_CONNECTION_NEW:
      break;

    case PEER_CONNECTION_CHECKING:
      if (agent_select_candidate_pair(&pc->agent, ports_get_epoch_time()) < 0) {
        /* Nothing succeeded and nothing is in progress. That is failure ONLY
         * once no further remote candidate can arrive (RFC 8838): the remote
         * has sent end-of-candidates and no .local name is still resolving.
         * Before that it is an empty check list — the browser's answer
         * routinely lands before its srflx/relay trickle does, and the
         * trickled candidate is paired the moment it arrives
         * (peer_connection_add_ice_candidate). The wait is bounded by the
         * caller's gather timeout. Replies still on their way are read, so
         * one that lands after its pair's window still connects. */
        if (agent_ice_exhausted(&pc->agent)) {
          pc->ice_failure = (pc->agent.candidate_pairs_num == 0)
                                ? PEER_ICE_FAILURE_NO_PAIRS
                                : PEER_ICE_FAILURE_CHECKS_FAILED;
          LOGI("ICE failed: %s (pairs=%d)",
               pc->ice_failure == PEER_ICE_FAILURE_NO_PAIRS ? "no candidate pairs"
                                                             : "all checks failed",
               pc->agent.candidate_pairs_num);
          STATE_CHANGED(pc, PEER_CONNECTION_FAILED);
        } else {
          agent_receive_pending(&pc->agent);
        }
      } else if (agent_connectivity_check(&pc->agent, ports_get_epoch_time()) == 0) {
        pc->b_dtls_handshake_logged = 0;  /* fresh handshake attempt: re-arm the once-only log below */
        STATE_CHANGED(pc, PEER_CONNECTION_CONNECTED);
      }
      break;

    case PEER_CONNECTION_CONNECTED: {
      /* Pass the selected remote candidate's address to DTLS handshake.
       * This is critical for multi-client support - mbedtls uses the transport ID
       * (derived from this address) to distinguish between simultaneous DTLS sessions.
       * Without a unique transport ID per client, cookies and sessions get confused.
       *
       * STEP-WISE / NON-BLOCKING: dtls_srtp_handshake() performs at most one
       * mbedtls_ssl_handshake() step per call and returns DTLS_SRTP_HS_WANT
       * while the handshake is still in progress (see dtls_srtp.c). This case
       * must therefore be re-entered — state stays CONNECTED — on later
       * peer_connection_loop() ticks rather than blocking here until the
       * handshake finishes or times out. That is what stops one peer's DTLS
       * handshake (e.g. hung because a browser vanished mid-connect) from
       * freezing every OTHER peer's turn on the single-threaded signaling
       * reactor for up to DTLS_HANDSHAKE_TIMEOUT_S (15s) — previously the
       * do/while inside dtls_srtp_do_handshake() ran entirely inside this one
       * call before returning control here. */
      if (!pc->b_dtls_handshake_logged) {
        LOGI("Starting DTLS handshake (PEER_CONNECTION_CONNECTED)");
        pc->b_dtls_handshake_logged = 1;
      }

      int dtls_ret = dtls_srtp_handshake(&pc->dtls_srtp, &pc->agent.selected_pair->remote->addr);

      if (dtls_ret == DTLS_SRTP_HS_WANT) {
        /* Not done yet — stay in CONNECTED and yield back to the reactor so
         * every other peer gets its turn this tick; we resume the handshake
         * (dtls_srtp's internal state/deadline persist) next time we're
         * called. */
        break;
      }

      if (dtls_ret == 0) {
        LOGD("DTLS-SRTP handshake done");

        /* Half-open-peer diagnostic baseline (see the struct field comment):
         * stamp the moment DTLS finished so a later stuck-SCTP retransmit loop
         * can report how long this peer has been half-open. */
        pc->dtls_complete_ms = ports_get_epoch_time();
        pc->sctp_retransmit_count = 0;
        pc->b_half_open_logged = 0;

        if (pc->config.datachannel) {
          LOGI("SCTP create socket");
          sctp_create_association(&pc->sctp, &pc->dtls_srtp);
          pc->sctp.userdata = pc->config.user_data;
        }

        STATE_CHANGED(pc, PEER_CONNECTION_COMPLETED);
      } else {
        /* DTLS handshake failed - move to FAILED state to stop retrying */
        LOGE("DTLS handshake failed with error %d, connection failed", dtls_ret);
        pc->ice_failure = PEER_ICE_FAILURE_DTLS;
        STATE_CHANGED(pc, PEER_CONNECTION_FAILED);
      }
      break;
    }
    case PEER_CONNECTION_COMPLETED: {
      /* TEMP INSTRUMENT (pc.loop phase decomposition — see PC_LOOP_SLOW_MS
       * above): per-phase wall-clock accumulators for THIS call of
       * peer_connection_loop(), same clock (ports_get_epoch_time, ms) as the
       * caller's "slow pc.loop" timer in sigshell.c. Reset every call. Logged once at the end of this case iff the
       * case's total wall time exceeds PC_LOOP_SLOW_MS — no per-call spam. */
      uint32_t pl_case_start_ms = ports_get_epoch_time();
      uint32_t pl_recv_ms = 0, pl_dtls_resend_ms = 0, pl_rtcp_ms = 0,
               pl_dtls_read_ms = 0, pl_rtp_ms = 0,
               pl_sr_lockwait_ms = 0, pl_sr_send_ms = 0;

      /* Drain all pending packets from the socket.
       * STUN consent requests arrive frequently (~16/sec) and we must respond
       * to all of them. agent_recv returns 0 for STUN (handled internally,
       * INCLUDING any consent-response send — there is no separate STUN send
       * call site at this level, so its cost is folded into pl_recv_ms),
       * >0 for data packets, <0 when no more data is available. */
      for (;;) {
        uint32_t pl_recv_t0 = ports_get_epoch_time();
        pc->agent_ret = agent_recv(&pc->agent, pc->agent_buf, sizeof(pc->agent_buf));
        pl_recv_ms += ports_get_epoch_time() - pl_recv_t0;
        if (pc->agent_ret < 0) break;

        if (pc->agent_ret == 0) {
          /* STUN packet was handled internally, continue draining */
          pc->in_stun_pkts++;
          continue;
        }
        pc->in_data_pkts++;

        LOGD("agent_recv %d", pc->agent_ret);

        if (pc->agent_buf[0] == 0x14 /* CCS */ || pc->agent_buf[0] == 0x16 /* handshake */) {
          /* A ChangeCipherSpec or handshake record arriving AFTER we reached
           * COMPLETED means the PEER's DTLS handshake did not finish: it is
           * retransmitting its last flight because it never received OUR final
           * flight (CCS+Finished lost in transit). This MUST be checked before
           * rtp_packet_validate — that classifier only inspects the RTP payload-
           * type bits and mis-claims a DTLS record (its 2nd byte 0xfe makes
           * pt==126, which passes `>= 96`), so a handshake retransmit would
           * otherwise be decoded as RTP and dropped, never reaching this
           * recovery. Real RTP/RTCP always has the version bit set (byte0 >=
           * 0x80), so 0x14/0x16 is unambiguously DTLS. mbedtls kept our last
           * flight for exactly this case (RFC 6347 §4.2.4) — resend it so a lost
           * final flight self-heals instead of wedging the data channel forever
           * (DTLS half-open, SCTP INIT retransmitted into the void, no video).
           * Guard on datachannel + SCTP-not-up: once the peer's DTLS completes it
           * sends app-data (0x17), not handshake records, so this goes quiet. */
          if (pc->config.datachannel && !sctp_is_connected(&pc->sctp)) {
            pc->sctp_retransmit_count++;
            LOGW("DTLS peer retransmitting flight post-complete (ct=0x%02x), SCTP down"
                 " — resending server final flight", pc->agent_buf[0]);
            {
              uint32_t pl_dr_t0 = ports_get_epoch_time();
              dtls_srtp_resend(&pc->dtls_srtp);
              pl_dtls_resend_ms += ports_get_epoch_time() - pl_dr_t0;
            }

            /* Orphan/half-open visibility: fire ONCE per peer, the first time
             * it's been stuck (DTLS up, SCTP never opened) for >3s. Low-volume
             * by design — this is what lets a bug report show orphaned peers
             * accumulating across a handful of browser refreshes without
             * re-introducing per-retransmit log spam (the LOGW above already
             * fires every retransmit; this does not). */
            if (!pc->b_half_open_logged) {
              uint32_t age_ms = ports_get_epoch_time() - pc->dtls_complete_ms;
              if (age_ms > 3000) {
                LOGI("peer half-open (DTLS up, SCTP down) age_ms=%u retransmits=%u",
                     age_ms, pc->sctp_retransmit_count);
                pc->b_half_open_logged = 1;
              }
            }
          }

        } else if (rtcp_probe(pc->agent_buf, pc->agent_ret)) {
          LOGD("Got RTCP packet");
          uint32_t pl_rtcp_t0 = ports_get_epoch_time();
          peer_connection_on_srtcp(pc);
          pl_rtcp_ms += ports_get_epoch_time() - pl_rtcp_t0;

        } else if (dtls_srtp_probe(pc->agent_buf)) {
          /* Drain ssl_read until WANT_READ (returned as 0). mbedtls returns
           * ONE plaintext record per ssl_read call but a single UDP datagram
           * can carry multiple DTLS records — without the drain loop, every
           * record after the first in the same packet gets silently dropped
           * (it sits in mbedtls's internal buffer until the next BIO_recv
           * overwrites it). */
          int ret;
          uint32_t pl_dread_t0 = ports_get_epoch_time();
          do {
            ret = dtls_srtp_read(&pc->dtls_srtp, pc->temp_buf, sizeof(pc->temp_buf));
            LOGD("Got DTLS data %d", ret);
            if (ret > 0) {
              sctp_incoming_data(&pc->sctp, (char*)pc->temp_buf, ret);
            } else if (ret < 0) {
              /* dtls_srtp_read logs the mbedtls error name and code. */
              LOGW("DTLS dispatch: mbedtls_ssl_read error %d on %d-byte wire packet a=%p",
                   ret, pc->agent_ret, (void*)&pc->sctp);
            }
          } while (ret > 0);
          pl_dtls_read_ms += ports_get_epoch_time() - pl_dread_t0;

        } else if (rtp_packet_validate(pc->agent_buf, pc->agent_ret)) {
          LOGD("Got RTP packet");

          uint32_t pl_rtp_t0 = ports_get_epoch_time();
          peer_connection_on_srtp(pc);
          pl_rtp_ms += ports_get_epoch_time() - pl_rtp_t0;

        } else {
          LOGW("Unknown data");
        }
      }

      if (pc->rx) rx_tick(pc, rx_now_ms(pc));

      agent_consent_tick(&pc->agent, ports_get_epoch_time());
      if (CONFIG_KEEPALIVE_TIMEOUT > 0 && agent_liveness_expired(&pc->agent, ports_get_epoch_time())) {
        LOGI("liveness timeout: no inbound binding request or consent response");
        STATE_CHANGED(pc, PEER_CONNECTION_CLOSED);
      }

      /* ── Periodic RTCP Sender Report ───────────────────────────────────
       * Send ~1 s SR for the video SSRC.  The SR's NTP↔RTP mapping lets
       * Chrome's RemoteNtpTimeEstimator cancel inter-machine clock skew so
       * requestVideoFrameCallback.captureTime is skew-free.
       * Only emitted if we've sent at least one RTP packet (sr_packets_sent > 0)
       * so we don't flood before the stream starts.                           */
      {
        uint32_t now_ms = ports_get_epoch_time();
        if (pc->sr_packets_sent > 0 &&
            (pc->last_sr_ms == 0 || (now_ms - pc->last_sr_ms) >= RTCP_SR_INTERVAL_MS)) {
          pc->last_sr_ms = now_ms;

          /* Use the most recent frame's (RTP, NTP) reference captured in
           * send_video. This is a true point in the WIRE RTP timebase paired
           * with its capture wall-clock, so the receiver's RTP↔NTP estimator
           * stays consistent with the per-packet RTP timestamps and with
           * abs-capture-time — even when the capture clock isn't CLOCK_MONOTONIC.
           * (Independently sampling clock_gettime here desynced the mapping from
           * the wire whenever capture_time_ns came from a foreign clock.)      */
          uint64_t ntp_now    = pc->sr_ref_ntp;
          uint32_t rtp_ts_now = pc->sr_ref_rtp;

          uint8_t sr_buf[28 + SRTP_MAX_TRAILER_LEN + 4];
          int sr_len = rtcp_build_sr(sr_buf, SSRC_H264, ntp_now, rtp_ts_now,
                                     pc->sr_packets_sent, pc->sr_octets_sent);
          /* TEMP INSTRUMENT (pc.loop phase decomposition): time the send_mtx
           * acquire separately from the locked encrypt+send. */
          uint32_t pl_sr_t0 = ports_get_epoch_time();
          pthread_mutex_lock(&pc->send_mtx);
          uint32_t pl_sr_t1 = ports_get_epoch_time();
          if (dtls_srtp_encrypt_rctp_packet(&pc->dtls_srtp, sr_buf, &sr_len) == 0) {
            agent_send(&pc->agent, sr_buf, (size_t)sr_len);
            rtcp_sr_history_add(&pc->sr_hist, ntp_now, sb_mono_us());
            LOGD("RTCP SR sent: ntp=0x%016llx rtp_ts=%u pkts=%u octets=%u",
                 (unsigned long long)ntp_now, rtp_ts_now,
                 pc->sr_packets_sent, pc->sr_octets_sent);
          }
          pthread_mutex_unlock(&pc->send_mtx);
          uint32_t pl_sr_t2 = ports_get_epoch_time();
          pl_sr_lockwait_ms += pl_sr_t1 - pl_sr_t0;
          pl_sr_send_ms += pl_sr_t2 - pl_sr_t1;
        }
      }

      /* TEMP INSTRUMENT (pc.loop phase decomposition — see PC_LOOP_SLOW_MS
       * above): one line, only when this call of the COMPLETED case ran long,
       * pinpointing which phase ate the time. */
      {
        uint32_t pl_total_ms = ports_get_epoch_time() - pl_case_start_ms;
        if (pl_total_ms >= PC_LOOP_SLOW_MS) {
          LOGI("pc.loop slow dur_ms=%u [recv=%u dtlsresend=%u rtcp=%u "
               "dtlsread=%u rtp=%u "
               "sr_lockwait=%u sr_send=%u]",
               pl_total_ms, pl_recv_ms, pl_dtls_resend_ms, pl_rtcp_ms,
               pl_dtls_read_ms, pl_rtp_ms,
               pl_sr_lockwait_ms, pl_sr_send_ms);
        }
      }

      break;
    }
    case PEER_CONNECTION_FAILED:
      break;
    case PEER_CONNECTION_DISCONNECTED:
      break;
    case PEER_CONNECTION_CLOSED:
      break;
    default:
      break;
  }

  return 0;
}

void peer_connection_set_remote_description(PeerConnection* pc, const char* sdp, SdpType type) {
  char* start = (char*)sdp;
  char* line = NULL;
  char buf[256];
  char* val_start = NULL;
  uint32_t* ssrc = NULL;
  DtlsSrtpRole role = DTLS_SRTP_ROLE_SERVER;
  int is_update = 0;
  Agent* agent = &pc->agent;
  uint8_t twcc_id = 0, pd_id = 0;
  int twcc_ext_found = 0, twcc_fb_found = 0, rtx_found = 0, pd_found = 0;
  uint8_t answered_codecs = 0, answered_rtx = 0;
  int in_video = 0;

  while ((line = strstr(start, "\r\n"))) {
    line = strstr(start, "\r\n");
    strncpy(buf, start, line - start);
    buf[line - start] = '\0';

    if (strstr(buf, "a=setup:passive")) {
      role = DTLS_SRTP_ROLE_CLIENT;
    }

    if (type == SDP_TYPE_ANSWER) {
      if (!twcc_ext_found && sdp_find_extmap_id(buf, TWCC_EXTMAP_URI, &twcc_id)) twcc_ext_found = 1;
      if (!pd_found && sdp_find_extmap_id(buf, RTP_PLAYOUT_DELAY_URI, &pd_id)) pd_found = 1;
      if (strstr(buf, "a=rtcp-fb:") && strstr(buf, " transport-cc")) twcc_fb_found = 1;
      if (strstr(buf, "a=rtpmap:") && strstr(buf, "rtx/90000")) rtx_found = 1;
      if (strstr(buf, "m=video")) in_video = 1;
      else if (strstr(buf, "m=")  == buf) in_video = 0;
      if (in_video && strstr(buf, "a=rtpmap:")) {
        if (strstr(buf, " H264/90000")) answered_codecs |= (uint8_t)(1u << CODEC_H264);
        if (strstr(buf, " H265/90000")) answered_codecs |= (uint8_t)(1u << CODEC_H265);
      }
      if (in_video && strstr(buf, "a=fmtp:") && strstr(buf, "apt=")) {
        const int apt = atoi(strstr(buf, "apt=") + 4);
        if (apt == PT_H264) answered_rtx |= (uint8_t)(1u << CODEC_H264);
        if (apt == PT_H265) answered_rtx |= (uint8_t)(1u << CODEC_H265);
      }
    }

    if (strstr(buf, "a=fingerprint")) {
      strncpy(pc->dtls_srtp.remote_fingerprint, buf + 22, DTLS_SRTP_FINGERPRINT_LENGTH);
    }

    if (strstr(buf, "a=ice-ufrag") &&
        strlen(agent->remote_ufrag) != 0 &&
        (strncmp(buf + strlen("a=ice-ufrag:"), agent->remote_ufrag, strlen(agent->remote_ufrag)) == 0)) {
      is_update = 1;
    }

    if (strstr(buf, "m=video")) {
      ssrc = NULL; /* the video SSRCs come from sdp_parse_video_offer below */
    } else if (strstr(buf, "m=audio")) {
      ssrc = &pc->remote_assrc;
    }

    if ((val_start = strstr(buf, "a=ssrc:")) && ssrc) {
      *ssrc = strtoul(val_start + 7, NULL, 10);
      LOGD("SSRC: %" PRIu32, *ssrc);
    }

    start = line + 2;
  }

  /* The media SSRC is the first of an ssrc-group:FID (the second is the RTX stream), or the first
   * a=ssrc of the video section. */
  if (pc->config.video_codec != CODEC_NONE) {
    SdpVideoOffer video;
    sdp_parse_video_offer(sdp, &video);
    if (video.has_media_ssrc) {
      pc->remote_vssrc = video.media_ssrc;
      pc->has_remote_vssrc = 1;
      LOGD("SSRC: %" PRIu32, pc->remote_vssrc);
    }
  }
  if (pc->rx && type == SDP_TYPE_OFFER) {
    char* copy = strdup(sdp);
    free(pc->rx->offer);
    pc->rx->offer = copy; /* NULL when out of memory: create_answer then has nothing to answer */
    rx_negotiate(pc, sdp);
  }

  if (is_update) {
    return;
  }

  if (type == SDP_TYPE_ANSWER) {
    if (pc->config.video_codec != CODEC_NONE) {
      /* The answer's codecs narrow the offered set; an answer that names none leaves it. */
      if (answered_codecs) pc->video_negotiated = answered_codecs;
      /* A single-codec offer has one RTX pair, so an answer that keeps RTX keeps it for the
       * codec; a dual offer's pairs are told apart by their apt. */
      if (rtx_found && !answered_rtx && !pc->video_dual) answered_rtx = pc->video_negotiated;
      pc->rtx_codecs = rtx_found ? (uint8_t)(answered_rtx & pc->video_negotiated) : 0;
      /* An answer that keeps only one of the offered codecs leaves the encoder on it. */
      if (!(pc->video_negotiated & (1u << atomic_load(&pc->cur_video_codec)))) {
        const MediaCodec kept = (pc->video_negotiated & (1u << CODEC_H264)) ? CODEC_H264 : CODEC_H265;
        rtp_encoder_set_video_codec(&pc->vrtp_encoder, kept);
        atomic_store(&pc->cur_video_codec, (int)kept);
      }
    }
    atomic_store_explicit(&pc->pd_ext_id, pd_found && pd_id >= 1 && pd_id <= 14 ? pd_id : 0, memory_order_release);
    /* The estimator exists only when the answer keeps both the sequence-number
     * extension and the feedback request. */
    if (twcc_ext_found && twcc_fb_found) {
      if (!pc->twcc_tx.ring && twcc_sender_init(&pc->twcc_tx, twcc_id, TWCC_SENT_RING_CAP) != 0)
        LOGW("twcc: sent ring alloc failed");
      if (pc->twcc_tx.ring) {
        pc->twcc_ext_id = twcc_id;
        pc->twcc_tx.ext_id = twcc_id;
        atomic_store_explicit(&pc->twcc_negotiated, 1, memory_order_release);
      } else {
        LOGW("twcc: transport-cc disabled for this peer");
      }
    } else {
      atomic_store_explicit(&pc->twcc_negotiated, 0, memory_order_release);
    }
  }

  agent_set_remote_description(&pc->agent, (char*)sdp);
  if (type == SDP_TYPE_ANSWER) {
    agent_update_candidate_pairs(&pc->agent);
    STATE_CHANGED(pc, PEER_CONNECTION_CHECKING);
  }
}

static const char* peer_connection_create_sdp(PeerConnection* pc, SdpType sdp_type) {
  char* description = (char*)pc->temp_buf;

  /* A receiver answers the offer it was given, so it needs one that offers its codec. */
  if (sdp_type == SDP_TYPE_ANSWER && pc->rx && (!pc->rx->offer || !pc->rx->has_media_pt)) {
    LOGE("no offered video payload type for the receiver's codec; no answer");
    return NULL;
  }

  memset(pc->temp_buf, 0, sizeof(pc->temp_buf));
  DtlsSrtpRole role = DTLS_SRTP_ROLE_SERVER;

  pc->sctp.connected = 0;

  switch (sdp_type) {
    case SDP_TYPE_OFFER:
      role = DTLS_SRTP_ROLE_SERVER;
      agent_clear_candidates(&pc->agent);
      pc->agent.mode = AGENT_MODE_CONTROLLING;
      break;
    case SDP_TYPE_ANSWER:
      role = DTLS_SRTP_ROLE_CLIENT;
      pc->agent.mode = AGENT_MODE_CONTROLLED;
      break;
    default:
      break;
  }

  dtls_srtp_reset_session(&pc->dtls_srtp);
  dtls_srtp_init(&pc->dtls_srtp, role, pc);
  pc->dtls_srtp.udp_recv = peer_connection_dtls_srtp_recv;
  pc->dtls_srtp.udp_send = peer_connection_dtls_srtp_send;

  memset(pc->sdp, 0, sizeof(pc->sdp));
  // TODO: check if we have video or audio codecs
  /* A receiver's answer writes its own bundle group from the offer's mids. */
  const int rx_answer = sdp_type == SDP_TYPE_ANSWER && pc->rx;
  sdp_create(pc->sdp,
             !rx_answer && pc->config.video_codec != CODEC_NONE,
             !rx_answer && pc->config.audio_codec != CODEC_NONE,
             !rx_answer && pc->config.datachannel);

  agent_create_ice_credential(&pc->agent);
  sdp_append(pc->sdp, "a=ice-ufrag:%s", pc->agent.local_ufrag);
  sdp_append(pc->sdp, "a=ice-pwd:%s", pc->agent.local_upwd);
  sdp_append(pc->sdp, "a=fingerprint:sha-256 %s", pc->dtls_srtp.local_fingerprint);
  sdp_append(pc->sdp, peer_connection_dtls_role_setup_value(role));

  if (sdp_type == SDP_TYPE_ANSWER && pc->rx) {
    if (sdp_append_recv_answer(pc->sdp, pc->rx->offer, rx_sdp_codec(pc->config.video_codec), RX_LOCAL_SSRC,
                               pc->config.datachannel != 0, rx_audio_rtpmap(pc->config.audio_codec)) != 0)
      return NULL;
  } else if (pc->video_dual) {
    sdp_append_h264_h265(pc->sdp, pc->config.rtx && pc->rtx_hist.slots ? 1 : 0,
                         pc->config.video_codec == CODEC_H265);
  } else if (pc->config.video_codec == CODEC_H264) {
    if (pc->config.fec)
      sdp_append_h264_fec(pc->sdp);
    else if (pc->config.rtx && pc->rtx_hist.slots)
      sdp_append_h264_rtx(pc->sdp);
    else
      sdp_append_h264(pc->sdp);
  } else if (pc->config.video_codec == CODEC_H265) {
    if (pc->config.fec)
      sdp_append_h265_fec(pc->sdp);
    else if (pc->config.rtx && pc->rtx_hist.slots)
      sdp_append_h265_rtx(pc->sdp);
    else
      sdp_append_h265(pc->sdp);
  }

  switch (rx_answer ? CODEC_NONE : pc->config.audio_codec) {
    case CODEC_PCMA:
      sdp_append_pcma(pc->sdp);
      break;
    case CODEC_PCMU:
      sdp_append_pcmu(pc->sdp);
      break;
    case CODEC_OPUS:
      sdp_append_opus(pc->sdp);
    default:
      break;
  }

  if (pc->config.datachannel && !rx_answer) { /* a receiver answers the offered section in place */
    sdp_append_datachannel(pc->sdp);
  }

  pc->b_local_description_created = 1;

  agent_gather_host_candidates(&pc->agent);

  /* Inject an extra host candidate when host_candidate_override is set (e.g.
   * "127.0.0.1:PORT" so a browser on the Docker host can reach the mapped
   * port without needing STUN/TURN).  The override candidate shares the same
   * UDP socket — the port in the string must match the socket's bound port. */
  if (pc->config.host_candidate_override[0] != '\0') {
    char override_ip[ADDRSTRLEN];
    int  override_port = 0;
    const char* colon = strrchr(pc->config.host_candidate_override, ':');
    if (colon && colon != pc->config.host_candidate_override) {
      size_t ip_len = (size_t)(colon - pc->config.host_candidate_override);
      if (ip_len < sizeof(override_ip)) {
        memcpy(override_ip, pc->config.host_candidate_override, ip_len);
        override_ip[ip_len] = '\0';
        override_port = atoi(colon + 1);
      }
    }
    if (override_port > 0) {
      Address override_addr;
      memset(&override_addr, 0, sizeof(override_addr));
      override_addr.family = AF_INET;
      override_addr.sin.sin_family = AF_INET;
      override_addr.sin.sin_addr.s_addr = inet_addr(override_ip);
      override_addr.sin.sin_port = htons((uint16_t)override_port);
      override_addr.port = override_port;
      IceCandidate* cand = pc->agent.local_candidates + pc->agent.local_candidates_count;
      ice_candidate_create(cand, pc->agent.local_candidates_count, ICE_CANDIDATE_TYPE_HOST, &override_addr);
      pc->agent.local_candidates_count++;
      LOGI("Added host candidate override: %s:%d", override_ip, override_port);
    }
  }

  /* The SDP carries the host candidates only. srflx and relay candidates are
   * gathered afterwards (peer_connection_gather_step) and reported through
   * ongathering, so the offer does not wait on a STUN or TURN server. */
  agent_get_local_description(&pc->agent, description, sizeof(pc->temp_buf));
  sdp_append(pc->sdp, description);

  if (pc->onicecandidate) {
    pc->onicecandidate(pc->sdp, pc->config.user_data);
  }

  pc->gather_reported = pc->agent.local_candidates_count;
  pc->gather_started = 0;
  for (size_t i = 0; i < sizeof(pc->config.ice_servers) / sizeof(pc->config.ice_servers[0]); ++i) {
    if (pc->config.ice_servers[i].urls) {
      LOGI("ice server: %s", pc->config.ice_servers[i].urls);
      agent_gather_begin(&pc->agent, pc->config.ice_servers[i].urls, pc->config.ice_servers[i].username,
                         pc->config.ice_servers[i].credential);
    }
  }
  if (pc->agent.gather_tasks_num > 0) {
    pc->gather_started = 1;
    if (pc->ongathering) pc->ongathering(PEER_GATHER_STARTED, NULL, pc->config.user_data);
  }

  return pc->sdp;
}

const char* peer_connection_create_offer(PeerConnection* pc) {
  return peer_connection_create_sdp(pc, SDP_TYPE_OFFER);
}

const char* peer_connection_create_answer(PeerConnection* pc) {
  const char* sdp = peer_connection_create_sdp(pc, SDP_TYPE_ANSWER);
  if (!sdp) return NULL;
  agent_update_candidate_pairs(&pc->agent);
  STATE_CHANGED(pc, PEER_CONNECTION_CHECKING);
  return sdp;
}

int peer_connection_send_rtcp_pil(PeerConnection* pc, uint32_t ssrc) {
  if (!pc) return -1;
  uint8_t pli[12];
  size_t n = rx_pli_build(RX_LOCAL_SSRC, ssrc, pli, sizeof(pli));
  if (n == 0) return -1;
  return rx_send_rtcp(pc, pli, n);
}

// callbacks
void peer_connection_on_connected(PeerConnection* pc, void (*on_connected)(void* userdata)) {
  pc->on_connected = on_connected;
}

void peer_connection_on_transport_feedback(PeerConnection* pc,
                                           void (*on_transport_feedback)(const twcc_arrival* arrivals, size_t count, void* userdata)) {
  pc->on_transport_feedback = on_transport_feedback;
}

int peer_connection_transport_cc_negotiated(PeerConnection* pc) {
  return pc && peer_connection_twcc_on(pc);
}

unsigned peer_connection_negotiated_video_codecs(const PeerConnection* pc) {
  return pc->video_negotiated;
}

int peer_connection_get_capture_ref(PeerConnection* pc, uint32_t* rtp, uint64_t* ntp) {
  if (!pc || !rtp || !ntp || pc->sr_ref_ntp == 0)
    return -1;  /* no video frame sent yet → no reference */
  *rtp = pc->sr_ref_rtp;
  *ntp = pc->sr_ref_ntp;
  return 0;
}

void peer_connection_onicecandidate(PeerConnection* pc, void (*onicecandidate)(char* sdp, void* userdata)) {
  pc->onicecandidate = onicecandidate;
}

void peer_connection_ongathering(PeerConnection* pc,
                                 void (*ongathering)(PeerGatherEvent event, const char* candidate, void* userdata)) {
  pc->ongathering = ongathering;
}

void peer_connection_oniceconnectionstatechange(PeerConnection* pc,
                                                void (*oniceconnectionstatechange)(PeerConnectionState state, void* userdata)) {
  pc->oniceconnectionstatechange = oniceconnectionstatechange;
}

void peer_connection_ondatachannel(PeerConnection* pc,
                                   void (*onmessage)(char* msg, size_t len, void* userdata, uint16_t sid),
                                   void (*onopen)(void* userdata),
                                   void (*onclose)(void* userdata)) {
  if (pc) {
    sctp_onopen(&pc->sctp, onopen);
    sctp_onclose(&pc->sctp, onclose);
    sctp_onmessage(&pc->sctp, onmessage);
  }
}

int peer_connection_lookup_sid(PeerConnection* pc, const char* label, uint16_t* sid) {
  for (int i = 0; i < pc->sctp.stream_count; i++) {
    if (strncmp(pc->sctp.stream_table[i].label, label, sizeof(pc->sctp.stream_table[i].label)) == 0) {
      *sid = pc->sctp.stream_table[i].sid;
      return 0;
    }
  }
  return -1;  // Not found
}

char* peer_connection_lookup_sid_label(PeerConnection* pc, uint16_t sid) {
  for (int i = 0; i < pc->sctp.stream_count; i++) {
    if (pc->sctp.stream_table[i].sid == sid) {
      return pc->sctp.stream_table[i].label;
    }
  }
  return NULL;  // Not found
}

/* JSEP/RFC 8838 end-of-candidates in its trickle forms: an empty candidate
 * string (what RTCPeerConnection.onicecandidate's null candidate becomes on
 * the wire), or the SDP attribute's name with or without its "a=" prefix. */
static int is_end_of_candidates(const char* candidate) {
  if (candidate[0] == '\0') return 1;
  if (strncmp(candidate, "a=", 2) == 0) candidate += 2;
  return strcmp(candidate, "end-of-candidates") == 0;
}

int peer_connection_add_ice_candidate(PeerConnection* pc, char* candidate) {
  Agent* agent = &pc->agent;
  char mdns_hostname[128];
  int parsed, i;

  if (!candidate) return -1;
  if (is_end_of_candidates(candidate)) {
    agent_set_remote_end_of_candidates(agent);
    return 0;
  }

  if (agent->remote_candidates_count >= AGENT_MAX_CANDIDATES) {
    LOGW("Remote candidate table full; ignoring trickled candidate");
    return -1;
  }
  IceCandidate* slot = &agent->remote_candidates[agent->remote_candidates_count];
  parsed = ice_candidate_from_description(slot, candidate, candidate + strlen(candidate),
                                          mdns_hostname, sizeof(mdns_hostname));
  if (parsed < 0) {
    return -1;
  }
  if (parsed == 1) {
    /* .local candidate: resolve asynchronously; promoted + paired on resolve. */
    if (agent_remote_candidate_permitted(agent, slot)) agent_queue_mdns_candidate(agent, slot, mdns_hostname);
    return 0;
  }

  /* Dedupe by foundation, same rule as the SDP parse path (a candidate often
   * arrives both in the answer SDP and as a trickle). */
  for (i = 0; i < agent->remote_candidates_count; i++) {
    if (strcmp(agent->remote_candidates[i].foundation, slot->foundation) == 0) {
      return 0;
    }
  }

  if (!agent_remote_candidate_permitted(agent, slot)) return 0;

  LOGD("Add candidate: %s", candidate);
  agent->remote_candidates_count++;
  /* Pair it now. Trickled candidates land AFTER the answer-time
   * agent_update_candidate_pairs() (the only bulk pairing call), so without
   * this they sat in the table unpaired and were never checked. */
  agent_pair_remote_candidate(agent, slot);
  return 0;
}

void peer_connection_test_sr_totals(const PeerConnection* pc, uint32_t* packets, uint32_t* octets) {
  *packets = pc->sr_packets_sent;
  *octets = pc->sr_octets_sent;
}
