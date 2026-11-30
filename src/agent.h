#ifndef AGENT_H_
#define AGENT_H_

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "base64.h"
#include "ice.h"
#include "socket.h"
#include "stun.h"
#include "utils.h"

#ifndef AGENT_MAX_DESCRIPTION
#define AGENT_MAX_DESCRIPTION 40960
#endif

#ifndef AGENT_MAX_CANDIDATES
#define AGENT_MAX_CANDIDATES 10
#endif

#ifndef AGENT_MAX_CANDIDATE_PAIRS
#define AGENT_MAX_CANDIDATE_PAIRS 100
#endif

typedef enum AgentState {

  AGENT_STATE_GATHERING_ENDED = 0,
  AGENT_STATE_GATHERING_STARTED,
  AGENT_STATE_GATHERING_COMPLETED,

} AgentState;

typedef enum AgentMode {

  AGENT_MODE_CONTROLLED = 0,
  AGENT_MODE_CONTROLLING

} AgentMode;

// A remote ".local" (mDNS-obfuscated) candidate parked while its name resolves
// asynchronously (mdns_async_*). `candidate` is complete except its IP.
//
// A parked candidate is a remote candidate that has not been admitted to the
// table yet, so the park can never legitimately need more slots than the table
// itself: a browser with several interfaces (a phone: one IPv4 plus a handful
// of IPv6 privacy addresses) mints one .local name per address per
// PeerConnection, and every one of them lands here before any can resolve.
#define AGENT_MAX_PENDING_MDNS AGENT_MAX_CANDIDATES

typedef struct AgentPendingMdns {
  int active;
  char hostname[128];
  IceCandidate candidate;
} AgentPendingMdns;

typedef struct Agent Agent;

/* One STUN/TURN server being gathered against. A task is a small state machine
 * advanced by agent_gather_poll and agent_gather_on_stun; nothing in it waits. */
typedef enum AgentGatherPhase {
  AGENT_GATHER_DONE = 0,
  AGENT_GATHER_WAIT_DNS,     /* the server name has no remembered address yet     */
  AGENT_GATHER_WAIT_BINDING, /* STUN: Binding request out                          */
  AGENT_GATHER_WAIT_CHALLENGE, /* TURN: unauthenticated Allocate out               */
  AGENT_GATHER_WAIT_ALLOCATE   /* TURN: authenticated Allocate out                 */
} AgentGatherPhase;

#define AGENT_MAX_GATHER_TASKS 5

#define AGENT_STASH_MAX 16
typedef struct AgentStashed {
  Address from;
  int len;
  uint8_t buf[1500];
} AgentStashed;

typedef struct AgentGatherTask {
  AgentGatherPhase phase;
  int is_turn;
  char host[64];
  int port;
  /* Copies: the caller's ICE server strings may be replaced (TURN credential
   * refresh) while gathering is still running. */
  char username[128];
  char credential[128];
  Address server;       /* valid once the phase has left WAIT_DNS */
  uint32_t deadline_ms; /* the phase gives up at this time        */
  uint32_t next_send_ms;
  StunMessage req;      /* the request being (re)sent             */
} AgentGatherTask;

#define AGENT_CONSENT_OUTSTANDING 4

struct Agent {
  char remote_ufrag[ICE_UFRAG_LENGTH + 1];
  char remote_upwd[ICE_UPWD_LENGTH + 1];

  char local_ufrag[ICE_UFRAG_LENGTH + 1];
  char local_upwd[ICE_UPWD_LENGTH + 1];

  IceCandidate local_candidates[AGENT_MAX_CANDIDATES];
  IceCandidate remote_candidates[AGENT_MAX_CANDIDATES];

  int local_candidates_count;
  int remote_candidates_count;

  UdpSocket udp_sockets[2];

  /* Optional interface to pin ICE to (copied from PeerConfiguration.bind_iface
   * before agent_create). Empty = legacy first-interface behaviour. 16 ==
   * IFNAMSIZ. */
  char bind_iface[16];

  /* The paths this agent may use (PeerPathPolicy.path_policy, copied before gathering), and
   * the addresses of the remote relay candidates a restricted policy dropped: a connectivity
   * check from one of them is refused, not learned as peer-reflexive. */
  PeerPathPolicy path_policy;
  Address excluded_relays[AGENT_MAX_CANDIDATES];
  int excluded_relays_num;
  /* The nominated path became a relay (advertised later at its endpoint) and no allowed pair
   * could take over: the connection has no usable path. */
  int path_lost;

  /* Optional fixed port to bind the media UDP socket to (0 = ephemeral).
   * Copied from PeerConfiguration.media_port before agent_create. */
  uint16_t media_port;

  Address host_addr;
  int b_host_addr;
  /* Liveness of the peer, renewed only by STUN (RFC 7675: consent is renewed
   * by STUN, NOT by received media — media can be replayed/spoofed). Two
   * things renew it, both stamped in last_liveness_ms (ports_get_epoch_time
   * domain), valid only when has_liveness is set:
   *   - an integrity-checked inbound Binding request from the peer (its
   *     consent checks, normally arriving every ~2.5 s), and
   *   - an integrity-checked Binding response, from the nominated pair's
   *     remote, to one of OUR consent checks.
   * The consent check is sent by agent_consent_tick() once the peer's own
   * checks have been absent for CONFIG_CONSENT_SILENCE_MS, then every
   * CONFIG_CONSENT_RETRY_MS for as long as they stay absent — answered or not.
   * A peer whose own checks go unanswered discards the connection after its
   * own timeout (Chromium destroys the pair and drops the media arriving on
   * it) and re-learns the path only from an inbound check, so the checks keep
   * coming at the retry cadence rather than pausing after each answer. The keepalive timeout (CONFIG_KEEPALIVE_TIMEOUT)
   * runs against this single stamp, and peer_connection_get_last_stun_rx_age_ms()
   * reports its age, so a peer whose inbound checks stop but who still answers
   * ours stays alive and a peer that does neither is closed. */
  uint32_t last_liveness_ms;
  int has_liveness;
  /* When the peer's own last integrity-checked Binding request arrived; valid
   * only when has_peer_request is set. agent_consent_tick() measures silence
   * from it. */
  uint32_t last_peer_request_ms;
  int has_peer_request;
  /* Outstanding consent checks: the transaction ids of the most recent sends,
   * so a response is credited only if it answers a request we made. */
  uint32_t consent_txid[AGENT_CONSENT_OUTSTANDING][3];
  int consent_txid_count;       /* valid entries in consent_txid            */
  int consent_txid_next;        /* ring slot the next send writes           */
  uint32_t consent_txid_seq;    /* distinguishes consecutive transaction ids */
  uint32_t last_consent_sent_ms;
  int has_consent_sent;
  uint32_t consent_sent_total;  /* consent checks sent this attempt          */
  uint32_t first_success_time;  // ms (ports_get_epoch_time) of first pair success; 0 = none yet
  AgentState state;

  AgentMode mode;

  IceCandidatePair candidate_pairs[AGENT_MAX_CANDIDATE_PAIRS];
  IceCandidatePair* selected_pair;
  IceCandidatePair* nominated_pair;

  int candidate_pairs_num;
  int use_candidate;
  uint32_t transaction_id[3];

  /* Remote .local candidates awaiting async mDNS resolution (see
   * agent_queue_mdns_candidate / agent_poll_mdns_candidates). */
  AgentPendingMdns pending_mdns[AGENT_MAX_PENDING_MDNS];

  /* ── Connection-attempt diagnostics (Plane A observability) ────────────────
   * Cumulative for this Agent's lifetime (one Agent per PeerConnection, one
   * PeerConnection per connection attempt — there is no ICE restart today, so
   * "per Agent" == "per attempt"). Read via peer_connection_get_diag(). Reset
   * to their zero/-1 defaults in agent_clear_candidates() (called once at
   * agent_create() and again at the top of every SDP_TYPE_OFFER, i.e. before
   * gathering starts for this attempt). */
  uint32_t turn_alloc_ok;         /* TURN Allocate succeeded (see agent_create_turn_addr) */
  uint32_t turn_alloc_rejected;   /* TURN authenticated Allocate rejected                 */
  uint32_t mdns_resolved;         /* remote .local candidate resolved + paired            */
  uint32_t mdns_queued;           /* remote .local candidate EVER queued for async resolve
                                   * this attempt (agent_queue_mdns_candidate) — the
                                   * "had a pending mDNS candidate" signal for Plane-B's
                                   * per-attempt died-at inference (webrtc-connection-
                                   * reliability.md). Distinct from mdns_resolved: an
                                   * attempt can queue N candidates and resolve zero of
                                   * them (the RC2 failure signature) or resolve none
                                   * because it never offered any (queued==0) — the two
                                   * cases must not be conflated. */
  int      selected_remote_type;  /* IceCandidateType of the selected pair's remote
                                   * candidate once agent_connectivity_check commits
                                   * (host=0/srflx=1/prflx=2/relay=3); -1 = not yet
                                   * selected for this attempt. */
  uint32_t mdns_timed_out;        /* remote .local candidates whose resolve gave up
                                   * (MDNS_TOTAL_TIMEOUT_MS elapsed) this attempt.   */

  /* RFC 8838 (trickle ICE) and RFC 8445 §6.1.2.3: the remote's candidate set is COMPLETE only
   * once it has said so — `a=end-of-candidates` in its description, or the
   * end-of-candidates trickle message. Until then an empty or fully-failed
   * check list is "nothing to check yet", not failure; more candidates may
   * still be on the wire (a browser trickles its srflx/relay after its host
   * candidates, and after its answer). Set by agent_set_remote_description /
   * agent_set_remote_end_of_candidates; reset per attempt. */
  int      remote_end_of_candidates;

  /* Server-reflexive and relay gathering runs after the offer is out. */
  AgentGatherTask gather_tasks[AGENT_MAX_GATHER_TASKS];
  int gather_tasks_num;
  AgentStashed stash[AGENT_STASH_MAX]; /* datagrams read by agent_gather_recv for agent_recv */
  int stash_count;
};

/* 1 when no further remote candidate can arrive: the remote has signalled
 * end-of-candidates AND no parked .local candidate is still resolving. Only
 * then may a check list with no succeeded/in-progress pair be declared
 * failed (peer_connection_loop). */
int agent_ice_exhausted(const Agent* agent);

/* Count of parked .local candidates still awaiting resolution. */
int agent_mdns_pending(const Agent* agent);

/* Record the remote's end-of-candidates signal (trickle form). */
void agent_set_remote_end_of_candidates(Agent* agent);

/* 1 when the path policy lets this remote candidate into the table; a dropped relay candidate's
 * address is remembered so checks from it are refused. */
int agent_remote_candidate_permitted(Agent* agent, const IceCandidate* c);

/* The host candidates (and nothing that touches the network). */
void agent_gather_host_candidates(Agent* agent);

/* Queue gathering against one ICE server URL. Returns 1 when a task was queued,
 * 0 when the URL is not usable (malformed, or stuns:/turns:, whose TLS
 * transports libpeer does not implement). Never resolves a name and never
 * waits: agent_gather_poll runs the exchange. */
int agent_gather_begin(Agent* agent, const char* urls, const char* username, const char* credential);

/* Advance every gathering task: send and resend requests, give up on the ones
 * past their deadline. Non-blocking. */
void agent_gather_poll(Agent* agent, uint32_t now_ms);

/* 1 while any task is still waiting for its server. */
int agent_gathering(const Agent* agent);

/* Abandon the tasks still running (the connection no longer needs more paths). */
void agent_gather_cancel(Agent* agent);

/* Read the socket for gathering replies only. A datagram that is not a reply
 * from a server being gathered (a browser's early connectivity check, say) is
 * kept and handed to agent_recv, in arrival order, the next time it is called:
 * the loop reads the socket for its own purposes only once there are pairs,
 * and processing those packets any earlier changes what the agent learns
 * before the answer. */
void agent_gather_recv(Agent* agent);

/* Offer a STUN response read from `from` to the gathering tasks. 1 when a task
 * took it. Called by agent_recv. */
int agent_gather_on_stun(Agent* agent, StunMessage* msg, const Address* from);

/* Pair a local candidate gathered after the remote description with every
 * remote candidate already known. */
void agent_pair_local_candidate(Agent* agent, IceCandidate* local);

void agent_create_ice_credential(Agent* agent);

void agent_get_local_description(Agent* agent, char* description, int length);

int agent_send(Agent* agent, const uint8_t* buf, int len);

int agent_recv(Agent* agent, uint8_t* buf, int len);

void agent_set_remote_description(Agent* agent, char* description);

// Pair one late-arriving remote candidate against every same-family local
// candidate (append-only; safe mid-CHECKING — see agent_add_prflx_candidate).
// Used for trickled candidates and async-resolved mDNS candidates, which land
// after the answer-time bulk pairing and would otherwise never be checked.
void agent_pair_remote_candidate(Agent* agent, IceCandidate* remote);

// Park a parsed-but-unresolved ".local" remote candidate (from
// ice_candidate_from_description returning 1) and kick off its async mDNS
// resolution. Idempotent per hostname.
void agent_queue_mdns_candidate(Agent* agent, const IceCandidate* candidate, const char* hostname);

// Pump pending .local resolutions (call every peer_connection_loop tick; cheap
// no-op when none are pending). A resolved name becomes a real remote
// candidate, incrementally paired against every local candidate — same
// append-only discipline as agent_add_prflx_candidate, so it is safe while
// connectivity checks are in flight. Failed/expired names are dropped.
void agent_poll_mdns_candidates(Agent* agent);

// Learn a peer-reflexive remote candidate from the source address of a
// validated inbound STUN binding request, and form candidate pairs for it.
// Lets a same-LAN connection succeed without resolving the browser's
// obfuscated mDNS (.local) host candidate. Returns the index of the (new or
// existing) remote candidate, or -1 if the candidate table is full.
int agent_add_prflx_candidate(Agent* agent, Address* addr);

// Returns the highest-priority candidate pair currently in the SUCCEEDED
// state, or NULL if none have succeeded. Used to prefer a direct (host/prflx/
// srflx) path over a relay regardless of which succeeded first or where it
// sits in the (partially unsorted) pair array.
IceCandidatePair* agent_best_succeeded_pair(Agent* agent);

/* Handle a validated inbound Binding request. `now_ms` is the
 * ports_get_epoch_time() reading the liveness stamp takes. */
void agent_process_stun_request(Agent* agent, StunMessage* stun_msg, Address* addr, uint32_t now_ms);

/* A Binding Response answers one of two things. If its transaction id is one of
 * our outstanding consent checks and it comes from the nominated pair's remote,
 * it renews liveness and changes no pair. Otherwise it credits every pair whose
 * remote is `from_addr`; a response from an address no pair names credits
 * nothing. */
void agent_process_stun_response(Agent* agent, StunMessage* stun_msg, Address* from_addr, uint32_t now_ms);

/* Send a consent check on the nominated pair when the peer's own checks have
 * been absent for CONFIG_CONSENT_SILENCE_MS (or, before the peer has sent any,
 * when liveness is that old), at most one per CONFIG_CONSENT_RETRY_MS. Returns 1
 * if a check was sent. Pair selection and nomination are untouched. */
int agent_consent_tick(Agent* agent, uint32_t now_ms);

/* 1 once CONFIG_KEEPALIVE_TIMEOUT has passed since the last proof of liveness,
 * or when there has been none. */
int agent_liveness_expired(const Agent* agent, uint32_t now_ms);

/* Age of the last proof of liveness in ms; returns 0 and sets *age_ms, or -1
 * when there has been none. */
int agent_liveness_age_ms(const Agent* agent, uint32_t now_ms, uint32_t* age_ms);

int agent_select_candidate_pair(Agent* agent, uint32_t now_ms);

int agent_connectivity_check(Agent* agent, uint32_t now_ms);

/* Read and handle waiting STUN packets without sending checks. A reply that
 * lands after its pair's window credits the pair in any state. */
void agent_receive_pending(Agent* agent);

void agent_clear_candidates(Agent* agent);

int agent_create(Agent* agent);

void agent_destroy(Agent* agent);

void agent_update_candidate_pairs(Agent* agent);

#endif  // AGENT_H_
