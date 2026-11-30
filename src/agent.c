#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <unistd.h>

#include "agent.h"
#include "base64.h"
#include "config.h"
#include "ice.h"
#include "ice_dns.h"
#include "mdns.h"
#include "ports.h"
#include "socket.h"
#include "stun.h"
#include "utils.h"

#define AGENT_POLL_TIMEOUT 1
/* Connectivity checks run on the wall clock: every in-progress pair sends a
 * check each AGENT_CONNCHECK_PERIOD_MS and stays in progress for
 * AGENT_PAIR_WINDOW_MS from its first check, however slow the replies are. All
 * pairs are checked at once, so a late-trickled pair starts at once. */
#define AGENT_CONNCHECK_PERIOD_MS 50
#define AGENT_PAIR_WINDOW_MS 3000
// After the first pair succeeds, keep checking for up to this long if a
// strictly higher-priority pair is still in progress, so a direct (host/prflx)
// path can win over a relay that merely answered first. Bounded so a
// genuinely relay-only peer still connects promptly.
#define AGENT_PAIR_SETTLE_MS 150

/* 1 when the policy lets a candidate of `type` be used as it is. A peer-reflexive candidate is
 * judged by where it came from (agent_source_allowed), not by its type. */
static int agent_type_allowed(const Agent* agent, IceCandidateType type) {
  switch (agent->path_policy) {
    case PEER_PATH_ANY:
      return 1;
    case PEER_PATH_DIRECT:
      return type == ICE_CANDIDATE_TYPE_HOST || type == ICE_CANDIDATE_TYPE_SRFLX;
    case PEER_PATH_LAN_ONLY:
      return type == ICE_CANDIDATE_TYPE_HOST;
  }
  return 0;
}

/* Keep the candidate in the table, or, when the policy drops it, remember a relay's address so
 * its traffic is refused by provenance. */
/* 1 when `a` is the address of a relay the remote advertised and the policy dropped. */
static int agent_is_excluded_relay(const Agent* agent, const Address* a) {
  for (int i = 0; i < agent->excluded_relays_num; i++)
    if (addr_equal(&agent->excluded_relays[i], a)) return 1;
  return 0;
}

static int agent_pair_permitted(const Agent* agent, const IceCandidate* local, const IceCandidate* remote);

/* A nominated or selected pair that is no longer permitted carries nothing more: another succeeded
 * allowed pair takes over, or the connection has no path (path_lost) and fails with that reason. */
static void agent_drop_excluded_nomination(Agent* agent) {
  IceCandidatePair* np = agent->nominated_pair;
  IceCandidatePair* sp = agent->selected_pair;
  const int np_bad = np && !agent_pair_permitted(agent, np->local, np->remote);
  const int sp_bad = sp && !agent_pair_permitted(agent, sp->local, sp->remote);
  if (!np_bad && !sp_bad) return;
  IceCandidatePair* best = agent_best_succeeded_pair(agent);
  agent->nominated_pair = best;
  agent->selected_pair = best;
  agent->path_lost = best == NULL;
}

int agent_remote_candidate_permitted(Agent* agent, const IceCandidate* c) {
  if (agent_type_allowed(agent, c->type)) return 1;
  if (c->type == ICE_CANDIDATE_TYPE_RELAY && agent->excluded_relays_num < AGENT_MAX_CANDIDATES) {
    agent->excluded_relays[agent->excluded_relays_num++] = c->addr;
    /* The endpoint is a relay's, whatever it was first taken for: pairs already made to it die. */
    for (int i = 0; i < agent->candidate_pairs_num; i++)
      if (addr_equal(&agent->candidate_pairs[i].remote->addr, &c->addr))
        agent->candidate_pairs[i].state = ICE_CANDIDATE_STATE_FAILED;
    agent_drop_excluded_nomination(agent);
  }
  return 0;
}

/* A restricted policy never learns a peer-reflexive candidate: its origin cannot be shown to be
 * a non-relay path, because a relay forwards from addresses nobody advertised. Traffic is used
 * only from the exact address of an allowed candidate the remote advertised. */
static int agent_source_allowed(const Agent* agent, const Address* from) {
  if (agent->path_policy == PEER_PATH_ANY) return 1;
  if (agent_is_excluded_relay(agent, from)) return 0;
  for (int i = 0; i < agent->remote_candidates_count; i++) {
    const IceCandidate* c = &agent->remote_candidates[i];
    if (c->type != ICE_CANDIDATE_TYPE_PRFLX && agent_type_allowed(agent, c->type) && addr_equal(&c->addr, from))
      return 1;
  }
  return 0;
}

/* A pair is usable only when both its candidates are of an allowed type. */
static int agent_pair_permitted(const Agent* agent, const IceCandidate* local, const IceCandidate* remote) {
  return agent_type_allowed(agent, local->type) && agent_type_allowed(agent, remote->type) &&
         !agent_is_excluded_relay(agent, &remote->addr);
}

void agent_clear_candidates(Agent* agent) {
  int i;
  agent->excluded_relays_num = 0;
  agent->local_candidates_count = 0;
  agent->remote_candidates_count = 0;
  agent->candidate_pairs_num = 0;
  agent->first_success_time = 0;
  for (i = 0; i < AGENT_MAX_PENDING_MDNS; i++) {
    agent->pending_mdns[i].active = 0;
  }
  /* Fresh attempt: reset the Plane-A/Plane-B diagnostics (see agent.h). */
  agent->turn_alloc_ok = 0;
  agent->turn_alloc_rejected = 0;
  agent->mdns_resolved = 0;
  agent->mdns_queued = 0;
  agent->mdns_timed_out = 0;
  agent->selected_remote_type = -1;
  agent->remote_end_of_candidates = 0;
  agent->gather_tasks_num = 0;
  agent->stash_count = 0;
  agent->has_liveness = 0;
  agent->last_liveness_ms = 0;
  agent->has_peer_request = 0;
  agent->last_peer_request_ms = 0;
  agent->consent_txid_count = 0;
  agent->consent_txid_next = 0;
  agent->has_consent_sent = 0;
  agent->last_consent_sent_ms = 0;
  agent->consent_sent_total = 0;
}

int agent_mdns_pending(const Agent* agent) {
  int i, n = 0;
  for (i = 0; i < AGENT_MAX_PENDING_MDNS; i++) {
    if (agent->pending_mdns[i].active) n++;
  }
  return n;
}

int agent_ice_exhausted(const Agent* agent) {
  return agent->remote_end_of_candidates && agent_mdns_pending(agent) == 0 && !agent_gathering(agent);
}

void agent_set_remote_end_of_candidates(Agent* agent) {
  if (!agent->remote_end_of_candidates) {
    LOGI("remote end-of-candidates");
  }
  agent->remote_end_of_candidates = 1;
}

int agent_create(Agent* agent) {
  int ret;
  /* Use the configured fixed port (0 = ephemeral). */
  if ((ret = udp_socket_open(&agent->udp_sockets[0], AF_INET, agent->media_port)) < 0) {
    LOGE("Failed to create UDP socket.");
    return ret;
  }
  LOGI("create IPv4 UDP socket: %d (port %d)", agent->udp_sockets[0].fd,
       agent->udp_sockets[0].bind_addr.port);
  /* Pin to the chosen NIC so egress media follows the advertised candidate
   * (no-op when bind_iface is empty / on platforms without SO_BINDTODEVICE). */
  udp_socket_bind_iface(&agent->udp_sockets[0], agent->bind_iface);

#if CONFIG_IPV6
  if ((ret = udp_socket_open(&agent->udp_sockets[1], AF_INET6, 0)) < 0) {
    LOGE("Failed to create IPv6 UDP socket.");
    return ret;
  }
  LOGI("create IPv6 UDP socket: %d", agent->udp_sockets[1].fd);
  udp_socket_bind_iface(&agent->udp_sockets[1], agent->bind_iface);
#endif

  agent_clear_candidates(agent);
  memset(agent->remote_ufrag, 0, sizeof(agent->remote_ufrag));
  memset(agent->remote_upwd, 0, sizeof(agent->remote_upwd));
  return 0;
}

void agent_destroy(Agent* agent) {
  if (agent->udp_sockets[0].fd > 0) {
    udp_socket_close(&agent->udp_sockets[0]);
  }

#if CONFIG_IPV6
  if (agent->udp_sockets[1].fd > 0) {
    udp_socket_close(&agent->udp_sockets[1]);
  }
#endif
}

static int agent_socket_recv(Agent* agent, Address* addr, uint8_t* buf, int len) {
  int ret = -1;
  int i = 0;
  int maxfd = -1;
  fd_set rfds;
  struct timeval tv;
  int addr_type[] = { AF_INET,
#if CONFIG_IPV6
                      AF_INET6,
#endif
  };

  tv.tv_sec = 0;
  tv.tv_usec = AGENT_POLL_TIMEOUT * 1000;
  FD_ZERO(&rfds);

  for (i = 0; i < sizeof(addr_type) / sizeof(addr_type[0]); i++) {
    if (agent->udp_sockets[i].fd > maxfd) {
      maxfd = agent->udp_sockets[i].fd;
    }
    if (agent->udp_sockets[i].fd >= 0) {
      FD_SET(agent->udp_sockets[i].fd, &rfds);
    }
  }

  ret = select(maxfd + 1, &rfds, NULL, NULL, &tv);
  if (ret < 0) {
    LOGE("select error");
  } else if (ret == 0) {
    // timeout - return -1 to indicate no data available
    ret = -1;
  } else {
    for (i = 0; i < 2; i++) {
      if (FD_ISSET(agent->udp_sockets[i].fd, &rfds)) {
        memset(buf, 0, len);
        ret = udp_socket_recvfrom(&agent->udp_sockets[i], addr, buf, len);
        break;
      }
    }
  }

  return ret;
}

static int agent_socket_send(Agent* agent, Address* addr, const uint8_t* buf, int len);

static int agent_socket_send(Agent* agent, Address* addr, const uint8_t* buf, int len) {
  switch (addr->family) {
    case AF_INET6:
      return udp_socket_sendto(&agent->udp_sockets[1], addr, buf, len);
    case AF_INET:
    default:
      return udp_socket_sendto(&agent->udp_sockets[0], addr, buf, len);
  }
  return -1;
}

static int agent_create_host_addr(Agent* agent) {
  int i, j;
  /* When the agent is pinned to an interface, gather the host candidate from
   * exactly that NIC (its name is also an exact-match prefix for
   * ports_get_host_addr). Otherwise fall back to the legacy compile-time
   * prefix list / first-interface behaviour. */
  const char* legacy_prefx[] = {CONFIG_IFACE_PREFIX};
  const char* pinned_prefx[] = {agent->bind_iface};
  const char** iface_prefx = (agent->bind_iface[0] != '\0') ? pinned_prefx : legacy_prefx;
  const int iface_prefx_count = (agent->bind_iface[0] != '\0')
                                    ? (int)(sizeof(pinned_prefx) / sizeof(pinned_prefx[0]))
                                    : (int)(sizeof(legacy_prefx) / sizeof(legacy_prefx[0]));
  IceCandidate* ice_candidate;
  int addr_type[] = { AF_INET,
#if CONFIG_IPV6
                      AF_INET6,
#endif
  };

  for (i = 0; i < sizeof(addr_type) / sizeof(addr_type[0]); i++) {
    for (j = 0; j < iface_prefx_count; j++) {
      ice_candidate = agent->local_candidates + agent->local_candidates_count;
      // only copy port and family to addr of ice candidate
      ice_candidate_create(ice_candidate, agent->local_candidates_count, ICE_CANDIDATE_TYPE_HOST,
                           &agent->udp_sockets[i].bind_addr);
      // if resolve host addr, add to local candidate
      if (ports_get_host_addr(&ice_candidate->addr, iface_prefx[j])) {
        agent->local_candidates_count++;
      }
    }
  }

  return 0;
}

void agent_gather_host_candidates(Agent* agent) { agent_create_host_addr(agent); }

/* ── Server-reflexive and relay gathering ──────────────────────────────────
 *
 * Gathering is a set of small state machines, one per ICE server, advanced by
 * agent_gather_poll (sends, resends, deadlines) and agent_gather_on_stun (the
 * replies, which agent_recv hands over — it is the only reader of the socket).
 * Nothing waits: the offer carries the host candidates and goes out first, and
 * each srflx/relay candidate is reported when its server answers.
 *
 * A server's address comes from the remembered table in ice_dns.c, never from
 * a lookup here. A name with no remembered address yet leaves its task in
 * WAIT_DNS until the background resolver has one or the wait runs out.
 *
 * A request is re-sent every AGENT_GATHER_RESEND_MS to ride out UDP loss and a
 * phase gives up after AGENT_GATHER_TIMEOUT_MS, so a task is over within
 * AGENT_GATHER_DNS_WAIT_MS + 2 * AGENT_GATHER_TIMEOUT_MS whatever the server
 * does. Replies are matched to a task by the server's address and the STUN
 * method: transaction ids are not distinct (see stun_msg_create). */
#define AGENT_GATHER_TIMEOUT_MS 500
#define AGENT_GATHER_RESEND_MS 150
#define AGENT_GATHER_DNS_WAIT_MS 1500

static int gather_time_reached(uint32_t now, uint32_t at) { return (int32_t)(now - at) >= 0; }

static int agent_add_local_candidate(Agent* agent, IceCandidateType type, const Address* addr) {
  if (!agent_type_allowed(agent, type)) return -1;
  if (agent->local_candidates_count >= AGENT_MAX_CANDIDATES) {
    LOGW("gather: local candidate table full");
    return -1;
  }
  IceCandidate* c = agent->local_candidates + agent->local_candidates_count++;
  ice_candidate_create(c, agent->local_candidates_count, type, (Address*)addr);
  /* Pair it with the remote candidates already known: the answer may have
   * landed while this server was still replying. */
  agent_pair_local_candidate(agent, c);
  return 0;
}

static void gather_build_binding(AgentGatherTask* t) {
  memset(&t->req, 0, sizeof(t->req));
  stun_msg_create(&t->req, STUN_CLASS_REQUEST | STUN_METHOD_BINDING);
}

static void gather_build_allocate(AgentGatherTask* t, const StunMessage* challenge) {
  uint32_t attr = ntohl(0x11000000);
  memset(&t->req, 0, sizeof(t->req));
  stun_msg_create(&t->req, STUN_METHOD_ALLOCATE);
  stun_msg_write_attr(&t->req, STUN_ATTR_TYPE_REQUESTED_TRANSPORT, sizeof(attr), (char*)&attr);  // UDP
  stun_msg_write_attr(&t->req, STUN_ATTR_TYPE_USERNAME, strlen(t->username), t->username);
  if (challenge) {
    stun_msg_write_attr(&t->req, STUN_ATTR_TYPE_NONCE, strlen(challenge->nonce), (char*)challenge->nonce);
    stun_msg_write_attr(&t->req, STUN_ATTR_TYPE_REALM, strlen(challenge->realm), (char*)challenge->realm);
    stun_msg_finish(&t->req, STUN_CREDENTIAL_LONG_TERM, t->credential, strlen(t->credential));
  }
}

/* A send the socket refuses ends the task: the route to that server is not
 * there, and resending every AGENT_GATHER_RESEND_MS into it only fills the log
 * and costs the lane's loop a failed syscall per attempt. */
static void gather_send(Agent* agent, AgentGatherTask* t, uint32_t now) {
  if (agent_socket_send(agent, &t->server, t->req.buf, t->req.size) == -1) {
    LOGE("gather: failed to send request to %s; giving up on it", t->host);
    t->phase = AGENT_GATHER_DONE;
    return;
  }
  t->next_send_ms = now + AGENT_GATHER_RESEND_MS;
}

static void gather_enter(Agent* agent, AgentGatherTask* t, AgentGatherPhase phase, uint32_t now) {
  t->phase = phase;
  t->deadline_ms = now + AGENT_GATHER_TIMEOUT_MS;
  gather_send(agent, t, now);
}

int agent_gather_begin(Agent* agent, const char* urls, const char* username, const char* credential) {
  bool is_tls = false;
  char host[64];
  int port = 0;

  if (ice_dns_parse_url(urls, &is_tls, host, sizeof(host), &port) != 0) {
    LOGE("Invalid ICE server URL");
    return 0;
  }
  /* stuns:/turns: need a TLS transport libpeer does not implement; it is
   * skipped before its name is ever looked at. */
  if (is_tls) {
    LOGD("Skipping unsupported ICE server scheme: %s", urls);
    return 0;
  }
  const int is_turn = strncmp(urls, "turn:", 5) == 0;
  if (!is_turn && strncmp(urls, "stun:", 5) != 0) {
    LOGE("Unknown ICE server scheme: %s", urls);
    return 0;
  }
  if (!agent_type_allowed(agent, is_turn ? ICE_CANDIDATE_TYPE_RELAY : ICE_CANDIDATE_TYPE_SRFLX)) {
    LOGD("ICE server %s skipped by the path policy", urls);
    return 0;
  }
  if (is_turn && (!username || !username[0] || !credential || !credential[0])) {
    LOGW("TURN server %s has no credentials; skipped", host);
    return 0;
  }
  if (agent->gather_tasks_num >= AGENT_MAX_GATHER_TASKS) {
    LOGW("gather: too many ICE servers; %s skipped", host);
    return 0;
  }

  AgentGatherTask* t = &agent->gather_tasks[agent->gather_tasks_num];
  memset(t, 0, sizeof(*t));
  t->is_turn = is_turn;
  t->port = port;
  snprintf(t->host, sizeof(t->host), "%s", host);
  if (is_turn) {
    if (snprintf(t->username, sizeof(t->username), "%s", username) >= (int)sizeof(t->username) ||
        snprintf(t->credential, sizeof(t->credential), "%s", credential) >= (int)sizeof(t->credential)) {
      LOGW("TURN credentials for %s do not fit; skipped", host);
      return 0;
    }
  }
  t->phase = AGENT_GATHER_WAIT_DNS;
  t->deadline_ms = ports_get_epoch_time() + AGENT_GATHER_DNS_WAIT_MS;
  agent->gather_tasks_num++;
  ice_dns_watch(host);
  return 1;
}

void agent_gather_poll(Agent* agent, uint32_t now) {
  for (int i = 0; i < agent->gather_tasks_num; i++) {
    AgentGatherTask* t = &agent->gather_tasks[i];
    if (t->phase == AGENT_GATHER_DONE) continue;

    if (t->phase == AGENT_GATHER_WAIT_DNS) {
      IceDnsLookup found = ice_dns_lookup(t->host);
      if (found.state == ICE_DNS_RESOLVED) {
        t->server = found.addr;
        addr_set_port(&t->server, (uint16_t)t->port);
        if (t->is_turn) {
          gather_build_allocate(t, NULL);
          gather_enter(agent, t, AGENT_GATHER_WAIT_CHALLENGE, now);
        } else {
          gather_build_binding(t);
          gather_enter(agent, t, AGENT_GATHER_WAIT_BINDING, now);
        }
      } else if (gather_time_reached(now, t->deadline_ms)) {
        LOGW("gather: %s has no resolved address; skipped", t->host);
        t->phase = AGENT_GATHER_DONE;
      }
      continue;
    }

    if (gather_time_reached(now, t->deadline_ms)) {
      LOGW("%s gather: no reply from %s", t->is_turn ? "TURN" : "STUN", t->host);
      t->phase = AGENT_GATHER_DONE;
    } else if (gather_time_reached(now, t->next_send_ms)) {
      gather_send(agent, t, now);
    }
  }
}

int agent_gathering(const Agent* agent) {
  for (int i = 0; i < agent->gather_tasks_num; i++) {
    if (agent->gather_tasks[i].phase != AGENT_GATHER_DONE) return 1;
  }
  return 0;
}

void agent_gather_cancel(Agent* agent) {
  for (int i = 0; i < agent->gather_tasks_num; i++) agent->gather_tasks[i].phase = AGENT_GATHER_DONE;
}

void agent_gather_recv(Agent* agent) {
  uint8_t buf[sizeof(agent->stash[0].buf)];
  for (int i = 0; i < 8; i++) {
    Address from;
    int n = agent_socket_recv(agent, &from, buf, sizeof(buf));
    if (n <= 0) return;
    if (stun_probe(buf, n) == 0 && (size_t)n <= STUN_ATTR_BUF_SIZE) {
      StunMessage msg;
      memset(&msg, 0, sizeof(msg));
      memcpy(msg.buf, buf, (size_t)n);
      msg.size = n;
      stun_parse_msg_buf(&msg);
      if ((msg.stunclass == STUN_CLASS_RESPONSE || msg.stunclass == STUN_CLASS_ERROR) &&
          agent_gather_on_stun(agent, &msg, &from)) {
        continue;
      }
    }
    if (agent->stash_count >= AGENT_STASH_MAX) {
      memmove(&agent->stash[0], &agent->stash[1], sizeof(agent->stash[0]) * (AGENT_STASH_MAX - 1));
      agent->stash_count--;
    }
    AgentStashed* st = &agent->stash[agent->stash_count++];
    st->from = from;
    st->len = n;
    memcpy(st->buf, buf, (size_t)n);
  }
}

int agent_gather_on_stun(Agent* agent, StunMessage* msg, const Address* from) {
  const uint32_t now = ports_get_epoch_time();
  for (int i = 0; i < agent->gather_tasks_num; i++) {
    AgentGatherTask* t = &agent->gather_tasks[i];
    if (t->phase == AGENT_GATHER_DONE || t->phase == AGENT_GATHER_WAIT_DNS) continue;
    if (!addr_equal(&t->server, from)) continue;

    if (t->phase == AGENT_GATHER_WAIT_BINDING && msg->stunmethod == STUN_METHOD_BINDING &&
        msg->stunclass == STUN_CLASS_RESPONSE) {
      agent_add_local_candidate(agent, ICE_CANDIDATE_TYPE_SRFLX, &msg->mapped_addr);
      t->phase = AGENT_GATHER_DONE;
      return 1;
    }
    if ((t->phase == AGENT_GATHER_WAIT_CHALLENGE || t->phase == AGENT_GATHER_WAIT_ALLOCATE) &&
        msg->stunmethod == STUN_METHOD_ALLOCATE) {
      if (msg->stunclass == STUN_CLASS_ERROR && t->phase == AGENT_GATHER_WAIT_CHALLENGE) {
        /* Expected first reply: the 401 challenge carrying realm+nonce for the
         * authenticated retry (long-term credential mechanism). */
        if (msg->nonce[0] == '\0' || msg->realm[0] == '\0') {
          LOGW("TURN gather: Allocate error without realm/nonce challenge");
          t->phase = AGENT_GATHER_DONE;
        } else {
          gather_build_allocate(t, msg);
          gather_enter(agent, t, AGENT_GATHER_WAIT_ALLOCATE, now);
        }
        return 1;
      }
      if (msg->stunclass == STUN_CLASS_RESPONSE) {
        agent_add_local_candidate(agent, ICE_CANDIDATE_TYPE_RELAY, &msg->relayed_addr);
        agent->turn_alloc_ok++;
      } else {
        LOGW("TURN gather: Allocate rejected (class=0x%04x)", msg->stunclass);
        if (t->phase == AGENT_GATHER_WAIT_ALLOCATE) agent->turn_alloc_rejected++;
      }
      t->phase = AGENT_GATHER_DONE;
      return 1;
    }
  }
  return 0;
}
void agent_create_ice_credential(Agent* agent) {
  memset(agent->local_ufrag, 0, sizeof(agent->local_ufrag));
  memset(agent->local_upwd, 0, sizeof(agent->local_upwd));

  utils_random_string(agent->local_ufrag, 4);
  utils_random_string(agent->local_upwd, 24);
}

void agent_get_local_description(Agent* agent, char* description, int length) {
  for (int i = 0; i < agent->local_candidates_count; i++) {
    ice_candidate_to_description(&agent->local_candidates[i], description + strlen(description), length - strlen(description));
  }

  // remove last \n
  description[strlen(description)] = '\0';
  LOGD("local description:\n%s", description);
}

int agent_send(Agent* agent, const uint8_t* buf, int len) {
  if (agent->nominated_pair == NULL) return -1; /* no path: nothing is sent */
  return agent_socket_send(agent, &agent->nominated_pair->remote->addr, buf, len);
}

static void agent_create_binding_response(Agent* agent, StunMessage* msg, Address* addr) {
  int size = 0;
  char username[584];
  char mapped_address[32];
  uint8_t mask[16];
  StunHeader* header;
  stun_msg_create(msg, STUN_CLASS_RESPONSE | STUN_METHOD_BINDING);
  header = (StunHeader*)msg->buf;
  memcpy(header->transaction_id, agent->transaction_id, sizeof(header->transaction_id));
  snprintf(username, sizeof(username), "%s:%s", agent->local_ufrag, agent->remote_ufrag);
  *((uint32_t*)mask) = htonl(MAGIC_COOKIE);
  memcpy(mask + 4, agent->transaction_id, sizeof(agent->transaction_id));
  size = stun_set_mapped_address(mapped_address, mask, addr);
  stun_msg_write_attr(msg, STUN_ATTR_TYPE_XOR_MAPPED_ADDRESS, size, mapped_address);
  stun_msg_write_attr(msg, STUN_ATTR_TYPE_USERNAME, strlen(username), username);
  stun_msg_finish(msg, STUN_CREDENTIAL_SHORT_TERM, agent->local_upwd, strlen(agent->local_upwd));
}

/* `txid` (3 words, network order) replaces the transaction id stun_msg_create
 * assigns; NULL keeps that id. */
/* A connectivity check nominates (USE_CANDIDATE when controlling); a consent
 * check only asks whether the peer is still there (RFC 7675 §5.1) and never
 * nominates. */
typedef enum { BINDING_CHECK, BINDING_CONSENT } BindingPurpose;

static void agent_build_binding_request(Agent* agent, StunMessage* msg, const uint32_t* txid, BindingPurpose purpose) {
  uint64_t tie_breaker = 0;  // always be controlled
  // send binding request
  stun_msg_create(msg, STUN_CLASS_REQUEST | STUN_METHOD_BINDING);
  if (txid != NULL) {
    memcpy(((StunHeader*)msg->buf)->transaction_id, txid, 3 * sizeof(uint32_t));
  }
  char username[584];
  memset(username, 0, sizeof(username));
  snprintf(username, sizeof(username), "%s:%s", agent->remote_ufrag, agent->local_ufrag);
  stun_msg_write_attr(msg, STUN_ATTR_TYPE_USERNAME, strlen(username), username);
  stun_msg_write_attr(msg, STUN_ATTR_TYPE_PRIORITY, 4, (char*)&agent->nominated_pair->priority);
  if (agent->mode == AGENT_MODE_CONTROLLING) {
    if (purpose == BINDING_CHECK) {
      stun_msg_write_attr(msg, STUN_ATTR_TYPE_USE_CANDIDATE, 0, NULL);
    }
    stun_msg_write_attr(msg, STUN_ATTR_TYPE_ICE_CONTROLLING, 8, (char*)&tie_breaker);
  } else {
    stun_msg_write_attr(msg, STUN_ATTR_TYPE_ICE_CONTROLLED, 8, (char*)&tie_breaker);
  }
  stun_msg_finish(msg, STUN_CREDENTIAL_SHORT_TERM, agent->remote_upwd, strlen(agent->remote_upwd));
}

static void agent_create_binding_request(Agent* agent, StunMessage* msg) {
  agent_build_binding_request(agent, msg, NULL, BINDING_CHECK);
}

static void agent_note_liveness(Agent* agent, uint32_t now_ms) {
  agent->last_liveness_ms = now_ms;
  agent->has_liveness = 1;
}

int agent_liveness_age_ms(const Agent* agent, uint32_t now_ms, uint32_t* age_ms) {
  if (!agent->has_liveness) {
    return -1;
  }
  *age_ms = now_ms - agent->last_liveness_ms;
  return 0;
}

int agent_liveness_expired(const Agent* agent, uint32_t now_ms) {
  uint32_t age;
  if (agent_liveness_age_ms(agent, now_ms, &age) != 0) {
    return 1;
  }
  return age > CONFIG_KEEPALIVE_TIMEOUT;
}

/* Transaction ids are unique per consent check (a response is credited only to
 * a request we made) and unpredictable enough to not be guessed from a prior
 * one: an FNV-1a mix of our secret ICE password, a sequence number and the
 * send time. MESSAGE-INTEGRITY is what authenticates the response. */
static void agent_next_consent_txid(Agent* agent, uint32_t now_ms, uint32_t txid[3]) {
  uint32_t h = 2166136261u;
  const char* p;
  for (p = agent->local_upwd; *p; p++) {
    h = (h ^ (uint8_t)*p) * 16777619u;
  }
  agent->consent_txid_seq++;
  for (int i = 0; i < 3; i++) {
    uint32_t word = (i == 0) ? agent->consent_txid_seq : (i == 1) ? now_ms : (agent->consent_txid_seq ^ now_ms);
    for (int b = 0; b < 4; b++) {
      h = (h ^ ((word >> (8 * b)) & 0xff)) * 16777619u;
    }
    txid[i] = h;
  }
}

int agent_consent_tick(Agent* agent, uint32_t now_ms) {
  uint32_t silence;
  if (agent->nominated_pair == NULL) {
    return 0;
  }
  if (agent->has_peer_request) {
    silence = now_ms - agent->last_peer_request_ms;
  } else if (agent_liveness_age_ms(agent, now_ms, &silence) != 0) {
    return 0;
  }
  if (silence < CONFIG_CONSENT_SILENCE_MS) {
    return 0;
  }
  if (agent->has_consent_sent && (uint32_t)(now_ms - agent->last_consent_sent_ms) < CONFIG_CONSENT_RETRY_MS) {
    return 0;
  }
  uint32_t txid[3];
  StunMessage req;
  memset(&req, 0, sizeof(req));
  agent_next_consent_txid(agent, now_ms, txid);
  agent_build_binding_request(agent, &req, txid, BINDING_CONSENT);
  memcpy(agent->consent_txid[agent->consent_txid_next], txid, sizeof(txid));
  agent->consent_txid_next = (agent->consent_txid_next + 1) % AGENT_CONSENT_OUTSTANDING;
  if (agent->consent_txid_count < AGENT_CONSENT_OUTSTANDING) {
    agent->consent_txid_count++;
  }
  agent->last_consent_sent_ms = now_ms;
  agent->has_consent_sent = 1;
  agent->consent_sent_total++;
  LOGD("peer silent %ums; sent consent check", silence);
  agent_socket_send(agent, &agent->nominated_pair->remote->addr, req.buf, req.size);
  return 1;
}

/* Pair one late-arriving remote candidate against every same-family local
 * candidate. Append-only (same discipline as agent_add_prflx_candidate):
 * existing pairs and the selected/nominated_pair pointers into the array are
 * untouched, so this is safe while connectivity checks are in flight. New
 * pairs start FROZEN and are picked up by the normal check pump. */
/* One pair per (local, remote). A remote candidate can reach the agent twice —
 * trickled, then again inside the answer — and pairing it twice puts identical
 * checks, wasting the pair table. */
static int agent_pair_exists(const Agent* agent, const IceCandidate* local, const IceCandidate* remote) {
  int i;
  for (i = 0; i < agent->candidate_pairs_num; i++) {
    if (agent->candidate_pairs[i].local == local && agent->candidate_pairs[i].remote == remote) {
      return 1;
    }
  }
  return 0;
}

void agent_pair_remote_candidate(Agent* agent, IceCandidate* remote) {
  int i;
  for (i = 0; i < agent->local_candidates_count; i++) {
    if (agent->local_candidates[i].addr.family != remote->addr.family) {
      continue;
    }
    if (agent_pair_exists(agent, &agent->local_candidates[i], remote) ||
        !agent_pair_permitted(agent, &agent->local_candidates[i], remote)) {
      continue;
    }
    if (agent->candidate_pairs_num >= AGENT_MAX_CANDIDATE_PAIRS) {
      LOGW("Cannot pair remote candidate: candidate pair table full");
      return;
    }
    IceCandidatePair* pair = &agent->candidate_pairs[agent->candidate_pairs_num];
    pair->local = &agent->local_candidates[i];
    pair->remote = remote;
    pair->priority = (uint64_t)agent->local_candidates[i].priority + (uint64_t)remote->priority;
    pair->state = ICE_CANDIDATE_STATE_FROZEN;
    pair->conncheck = 0;
    pair->start_ms = 0;
    pair->last_check_ms = 0;
    agent->candidate_pairs_num++;
  }
}

void agent_pair_local_candidate(Agent* agent, IceCandidate* local) {
  for (int j = 0; j < agent->remote_candidates_count; j++) {
    IceCandidate* remote = &agent->remote_candidates[j];
    if (local->addr.family != remote->addr.family || agent_pair_exists(agent, local, remote) ||
        !agent_pair_permitted(agent, local, remote))
      continue;
    if (agent->candidate_pairs_num >= AGENT_MAX_CANDIDATE_PAIRS) {
      LOGW("Cannot pair local candidate: candidate pair table full");
      return;
    }
    IceCandidatePair* pair = &agent->candidate_pairs[agent->candidate_pairs_num];
    pair->local = local;
    pair->remote = remote;
    pair->priority = (uint64_t)local->priority + (uint64_t)remote->priority;
    pair->state = ICE_CANDIDATE_STATE_FROZEN;
    pair->conncheck = 0;
    pair->start_ms = 0;
    pair->last_check_ms = 0;
    agent->candidate_pairs_num++;
  }
}

void agent_queue_mdns_candidate(Agent* agent, const IceCandidate* candidate, const char* hostname) {
  int i;
  for (i = 0; i < AGENT_MAX_PENDING_MDNS; i++) {
    if (agent->pending_mdns[i].active && strcmp(agent->pending_mdns[i].hostname, hostname) == 0) {
      return;  /* already pending on this agent */
    }
  }
  for (i = 0; i < AGENT_MAX_PENDING_MDNS; i++) {
    AgentPendingMdns* p = &agent->pending_mdns[i];
    if (p->active) {
      continue;
    }
    if (mdns_async_request(hostname) != 0) {
      return;
    }
    p->active = 1;
    snprintf(p->hostname, sizeof(p->hostname), "%s", hostname);
    p->candidate = *candidate;
    agent->mdns_queued++;
    LOGD("Queued mDNS candidate for async resolve: %s", hostname);
    return;
  }
  LOGW("Pending mDNS table full; dropping candidate %s", hostname);
}

void agent_poll_mdns_candidates(Agent* agent) {
  int i, j, state;
  Address resolved;
  char addr_string[ADDRSTRLEN];
  int has_active = 0;

  for (i = 0; i < AGENT_MAX_PENDING_MDNS; i++) {
    if (agent->pending_mdns[i].active) {
      has_active = 1;
      break;
    }
  }
  if (!has_active) {
    return;
  }

  mdns_async_poll();

  for (i = 0; i < AGENT_MAX_PENDING_MDNS; i++) {
    AgentPendingMdns* p = &agent->pending_mdns[i];
    if (!p->active) {
      continue;
    }
    state = mdns_async_lookup(p->hostname, &resolved);
    if (state == 0) {
      continue;  /* still resolving */
    }
    p->active = 0;
    if (state < 0) {
      agent->mdns_timed_out++;
      LOGD("mDNS candidate %s did not resolve; dropped (prflx still covers the direct path)", p->hostname);
      continue;
    }

    /* Fill in the resolved IP; port/priority/foundation were parsed up-front. */
    p->candidate.addr.sin.sin_addr = resolved.sin.sin_addr;
    addr_set_family(&p->candidate.addr, AF_INET);

    if (agent->remote_candidates_count >= AGENT_MAX_CANDIDATES) {
      LOGW("Remote candidate table full; dropping resolved %s", p->hostname);
      continue;
    }
    for (j = 0; j < agent->remote_candidates_count; j++) {
      if (strcmp(agent->remote_candidates[j].foundation, p->candidate.foundation) == 0) {
        break;
      }
    }
    if (j != agent->remote_candidates_count) {
      continue;  /* duplicate of an already-known candidate */
    }

    if (!agent_remote_candidate_permitted(agent, &p->candidate)) continue; /* a .local relay is a relay */

    IceCandidate* rc = &agent->remote_candidates[agent->remote_candidates_count++];
    *rc = p->candidate;
    agent_pair_remote_candidate(agent, rc);
    addr_to_string(&rc->addr, addr_string, sizeof(addr_string));
    agent->mdns_resolved++;
    LOGI("mDNS candidate resolved and paired: %s -> %s:%d", p->hostname, addr_string, rc->addr.port);
  }
}

int agent_add_prflx_candidate(Agent* agent, Address* addr) {
  int i;
  char addr_string[ADDRSTRLEN];

  if (!agent_source_allowed(agent, addr)) {
    addr_to_string(addr, addr_string, sizeof(addr_string));
    LOGI("Refused peer-reflexive candidate %s:%d: not an allowed path", addr_string, addr->port);
    return -1;
  }

  // Already known (host/srflx/relay/prflx)? Nothing to learn.
  for (i = 0; i < agent->remote_candidates_count; i++) {
    if (addr_equal(&agent->remote_candidates[i].addr, addr)) {
      return i;
    }
  }

  if (agent->remote_candidates_count >= AGENT_MAX_CANDIDATES) {
    LOGW("Cannot learn peer-reflexive candidate: remote candidate table full");
    return -1;
  }

  IceCandidate* prflx = &agent->remote_candidates[agent->remote_candidates_count];
  int prflx_idx = agent->remote_candidates_count;
  ice_candidate_create(prflx, prflx_idx, ICE_CANDIDATE_TYPE_PRFLX, addr);
  agent->remote_candidates_count++;

  addr_to_string(addr, addr_string, sizeof(addr_string));
  LOGI("Learned peer-reflexive candidate %s:%d (slot %d)", addr_string, addr->port, prflx_idx);

  // Pair it with every same-family local candidate and prime each pair for an
  // immediate triggered check (INPROGRESS). The validated inbound request is
  // itself proof the remote can reach us, so we confirm the reverse direction
  // right away rather than waiting for the frozen-pair pump. Appending leaves
  // existing pairs (and the selected/nominated_pair pointers into the array)
  // untouched.
  for (i = 0; i < agent->local_candidates_count; i++) {
    if (agent->local_candidates[i].addr.family != prflx->addr.family) {
      continue;
    }
    if (agent->candidate_pairs_num >= AGENT_MAX_CANDIDATE_PAIRS) {
      LOGW("Cannot add peer-reflexive pair: candidate pair table full");
      break;
    }
    IceCandidatePair* pair = &agent->candidate_pairs[agent->candidate_pairs_num];
    pair->local = &agent->local_candidates[i];
    pair->remote = prflx;
    pair->priority = (uint64_t)agent->local_candidates[i].priority + (uint64_t)prflx->priority;
    pair->state = ICE_CANDIDATE_STATE_INPROGRESS;
    pair->conncheck = 0;
    pair->start_ms = 0;
    pair->last_check_ms = 0;
    agent->candidate_pairs_num++;
  }

  return prflx_idx;
}

void agent_process_stun_request(Agent* agent, StunMessage* stun_msg, Address* addr, uint32_t now_ms) {
  StunMessage msg;
  StunHeader* header;
  switch (stun_msg->stunmethod) {
    case STUN_METHOD_BINDING:
      if (stun_msg_is_valid(stun_msg->buf, stun_msg->size, agent->local_upwd) == 0) {
        if (!agent_source_allowed(agent, addr)) break; /* a path the policy excludes: no response */
        header = (StunHeader*)stun_msg->buf;
        memcpy(agent->transaction_id, header->transaction_id, sizeof(header->transaction_id));
        agent_create_binding_response(agent, &msg, addr);
        agent_socket_send(agent, addr, msg.buf, msg.size);
        agent_note_liveness(agent, now_ms);
        agent->last_peer_request_ms = now_ms;
        agent->has_peer_request = 1;
        // Browsers hide their host candidate behind an mDNS .local name in the
        // SDP, but their connectivity checks still arrive from the real
        // address. Learn it as a peer-reflexive candidate so we can establish a
        // direct path without resolving mDNS at all.
        agent_add_prflx_candidate(agent, addr);
        /* RFC 8445 §7.3.1.4 triggered check: when we are CONTROLLING and ICE
         * has already been nominated (nominated_pair != NULL), the remote peer
         * may still be in the CHECKING state and has not yet received our
         * USE_CANDIDATE STUN request (race: our ICE completed before the
         * remote started its checks).  Send a triggered binding REQUEST to
         * the incoming address so the browser can complete its ICE nomination
         * and advance from CHECKING → CONNECTED.  Without this, the browser
         * times out in CHECKING (~15 s) and the WebRTC connection never opens. */
        if (agent->mode == AGENT_MODE_CONTROLLING && agent->nominated_pair != NULL) {
          StunMessage req;
          memset(&req, 0, sizeof(req));
          /* Temporarily point nominated_pair to the peer-reflexive entry so
           * agent_create_binding_request() uses the right priority value.
           * The message is sent directly to addr, not via the pair's remote. */
          IceCandidatePair* saved_nom = agent->nominated_pair;
          agent_create_binding_request(agent, &req);
          agent->nominated_pair = saved_nom;
          agent_socket_send(agent, addr, req.buf, req.size);
          {
            char trig_addr[ADDRSTRLEN];
            addr_to_string(addr, trig_addr, sizeof(trig_addr));
            LOGD("Sent triggered USE_CANDIDATE check to %s:%u", trig_addr, addr->port);
          }
        }
      }
      break;
    default:
      break;
  }
}

/* True, and the transaction retired, when `stun_msg` carries the id of an
 * outstanding consent check and arrives from the nominated pair's remote. */
static int agent_consent_response_matches(Agent* agent, const StunMessage* stun_msg, const Address* from_addr) {
  const StunHeader* header = (const StunHeader*)stun_msg->buf;
  if (agent->nominated_pair == NULL || !addr_equal(&agent->nominated_pair->remote->addr, from_addr)) {
    return 0;
  }
  for (int i = 0; i < agent->consent_txid_count; i++) {
    if (memcmp(agent->consent_txid[i], header->transaction_id, sizeof(header->transaction_id)) == 0) {
      memset(agent->consent_txid[i], 0, sizeof(agent->consent_txid[i]));
      return 1;
    }
  }
  return 0;
}

/* A Binding Response is evidence about exactly one address: the one it came
 * from. Every pair whose remote is that address succeeds, whatever state it
 * was in. A FROZEN pair can legitimately be answered — the triggered check in
 * agent_process_stun_request goes straight to the requester's address, which
 * may be a candidate paired after the in-progress slots filled — and that
 * answer is proof the path works, not a stray to be ignored.
 *
 * A response that matches no pair credits nothing. Crediting nominated_pair
 * instead marked a pair SUCCEEDED for a path that had never answered; the
 * agent then committed to it and sent every DTLS flight to a dead address. */
void agent_process_stun_response(Agent* agent, StunMessage* stun_msg, Address* from_addr, uint32_t now_ms) {
  int i;
  int matched = 0;
  switch (stun_msg->stunmethod) {
    case STUN_METHOD_BINDING:
      if (stun_msg_is_valid(stun_msg->buf, stun_msg->size, agent->remote_upwd) == 0) {
        /* A response to one of our consent checks proves the path is alive and
         * nothing else: it renews liveness and leaves every pair, selected_pair
         * and nominated_pair as they are. */
        if (agent_consent_response_matches(agent, stun_msg, from_addr)) {
          agent_note_liveness(agent, now_ms);
          break;
        }
        for (i = 0; i < agent->candidate_pairs_num; i++) {
          IceCandidatePair* pair = &agent->candidate_pairs[i];
          if (!addr_equal(&pair->remote->addr, from_addr) || !agent_pair_permitted(agent, pair->local, pair->remote)) {
            continue;
          }
          matched++;
          if (pair->state != ICE_CANDIDATE_STATE_SUCCEEDED) {
            LOGI("STUN response matched pair %d%s", i,
                 pair->state == ICE_CANDIDATE_STATE_INPROGRESS ? "" : " (not in progress)");
            pair->state = ICE_CANDIDATE_STATE_SUCCEEDED;
          }
        }
        if (matched == 0) {
          char addr_string[ADDRSTRLEN];
          addr_to_string(from_addr, addr_string, sizeof(addr_string));
          LOGD("STUN response from %s:%d matches no pair; ignored", addr_string, from_addr->port);
        }
      }
      break;
    default:
      break;
  }
}

int agent_recv(Agent* agent, uint8_t* buf, int len) {
  int ret = -1;
  StunMessage stun_msg;
  Address addr;
  if (agent->stash_count > 0) {
    AgentStashed* first = &agent->stash[0];
    ret = first->len < len ? first->len : len;
    memcpy(buf, first->buf, (size_t)ret);
    addr = first->from;
    memmove(&agent->stash[0], &agent->stash[1], sizeof(agent->stash[0]) * (size_t)(agent->stash_count - 1));
    agent->stash_count--;
  } else {
    ret = agent_socket_recv(agent, &addr, buf, len);
  }
  if (ret > 0 && agent_is_excluded_relay(agent, &addr)) return 0; /* a relay's traffic is dropped unread */
  if (ret > 0 && stun_probe(buf, len) == 0) {
    if ((size_t)ret > sizeof(stun_msg.buf)) {
      /* Oversized STUN datagram: a legitimate STUN message never approaches
       * STUN_ATTR_BUF_SIZE. Drop it rather than truncating into
       * stun_msg.buf, which would corrupt the attribute TLV stream and let
       * stun_parse_msg_buf() walk past the buffer. Treat as consumed (like
       * any other STUN packet) so callers don't mistake the raw bytes for
       * a DTLS record. */
      LOGW("Dropping oversized STUN datagram (%d bytes > %zu byte buffer)", ret, sizeof(stun_msg.buf));
      return 0;
    }
    memcpy(stun_msg.buf, buf, ret);
    stun_msg.size = ret;
    stun_parse_msg_buf(&stun_msg);
    switch (stun_msg.stunclass) {
      case STUN_CLASS_REQUEST:
        agent_process_stun_request(agent, &stun_msg, &addr, ports_get_epoch_time());
        break;
      case STUN_CLASS_RESPONSE:
        if (!agent_gather_on_stun(agent, &stun_msg, &addr)) {
          agent_process_stun_response(agent, &stun_msg, &addr, ports_get_epoch_time());
        }
        break;
      case STUN_CLASS_ERROR:
        (void)agent_gather_on_stun(agent, &stun_msg, &addr);
        break;
      default:
        break;
    }
    ret = 0;
  }
  return ret;
}

void agent_set_remote_description(Agent* agent, char* description) {
  /*
  a=ice-ufrag:Iexb
  a=ice-pwd:IexbSoY7JulyMbjKwISsG9
  a=candidate:1 1 UDP 1 36.231.28.50 38143 typ srflx
  */
  int i;

  LOGD("Set remote description:\n%s", description);

  char* line_start = description;
  char* line_end = NULL;

  while ((line_end = strstr(line_start, "\r\n")) != NULL) {
    if (strncmp(line_start, "a=ice-ufrag:", strlen("a=ice-ufrag:")) == 0) {
      strncpy(agent->remote_ufrag, line_start + strlen("a=ice-ufrag:"), line_end - line_start - strlen("a=ice-ufrag:"));

    } else if (strncmp(line_start, "a=ice-pwd:", strlen("a=ice-pwd:")) == 0) {
      strncpy(agent->remote_upwd, line_start + strlen("a=ice-pwd:"), line_end - line_start - strlen("a=ice-pwd:"));

    } else if (strncmp(line_start, "a=end-of-candidates", strlen("a=end-of-candidates")) == 0) {
      agent_set_remote_end_of_candidates(agent);

    } else if (strncmp(line_start, "a=candidate:", strlen("a=candidate:")) == 0) {
      char mdns_hostname[128];
      int parsed;
      if (agent->remote_candidates_count >= AGENT_MAX_CANDIDATES) {
        LOGW("Remote candidate table full; ignoring further SDP candidates");
        line_start = line_end + 2;
        continue;
      }
      parsed = ice_candidate_from_description(&agent->remote_candidates[agent->remote_candidates_count],
                                              line_start, line_end, mdns_hostname, sizeof(mdns_hostname));
      if (parsed == 1) {
        /* .local candidate: park it for async mDNS resolution (it is promoted
         * into the table + paired by agent_poll_mdns_candidates on resolve). */
        if (agent_remote_candidate_permitted(agent, &agent->remote_candidates[agent->remote_candidates_count]))
          agent_queue_mdns_candidate(agent, &agent->remote_candidates[agent->remote_candidates_count], mdns_hostname);
      } else if (parsed == 0) {
        for (i = 0; i < agent->remote_candidates_count; i++) {
          if (strcmp(agent->remote_candidates[i].foundation, agent->remote_candidates[agent->remote_candidates_count].foundation) == 0) {
            break;
          }
        }
        if (i == agent->remote_candidates_count &&
            agent_remote_candidate_permitted(agent, &agent->remote_candidates[agent->remote_candidates_count])) {
          agent->remote_candidates_count++;
        }
      }
    }

    line_start = line_end + 2;
  }

  LOGD("remote ufrag: %s", agent->remote_ufrag);
  LOGD("remote upwd: %s", agent->remote_upwd);
}

// Comparator for sorting candidate pairs by priority (highest first)
static int compare_pairs_by_priority(const void* a, const void* b) {
  const IceCandidatePair* pa = (const IceCandidatePair*)a;
  const IceCandidatePair* pb = (const IceCandidatePair*)b;
  // Higher priority first
  if (pb->priority > pa->priority) return 1;
  if (pb->priority < pa->priority) return -1;
  return 0;
}

void agent_update_candidate_pairs(Agent* agent) {
  int i, j;
  // Please set gather candidates before set remote description
  LOGI("Updating candidate pairs: local=%d, remote=%d", agent->local_candidates_count, agent->remote_candidates_count);
  for (i = 0; i < agent->local_candidates_count; i++) {
    for (j = 0; j < agent->remote_candidates_count; j++) {
      if (agent->local_candidates[i].addr.family == agent->remote_candidates[j].addr.family &&
          !agent_pair_exists(agent, &agent->local_candidates[i], &agent->remote_candidates[j]) &&
          agent_pair_permitted(agent, &agent->local_candidates[i], &agent->remote_candidates[j]) &&
          agent->candidate_pairs_num < AGENT_MAX_CANDIDATE_PAIRS) {
        agent->candidate_pairs[agent->candidate_pairs_num].local = &agent->local_candidates[i];
        agent->candidate_pairs[agent->candidate_pairs_num].remote = &agent->remote_candidates[j];
        agent->candidate_pairs[agent->candidate_pairs_num].priority = agent->local_candidates[i].priority + agent->remote_candidates[j].priority;
        agent->candidate_pairs[agent->candidate_pairs_num].state = ICE_CANDIDATE_STATE_FROZEN;
        agent->candidate_pairs_num++;
      }
    }
  }

  // Sort by priority (highest first) - RFC 5245 optimization
  if (agent->candidate_pairs_num > 1) {
    qsort(agent->candidate_pairs, agent->candidate_pairs_num,
          sizeof(IceCandidatePair), compare_pairs_by_priority);
    LOGD("Sorted %d candidate pairs by priority", agent->candidate_pairs_num);
  }

  LOGI("Created %d candidate pairs", agent->candidate_pairs_num);
}

// Send binding request to a specific pair
static void agent_send_binding_to_pair(Agent* agent, IceCandidatePair* pair) {
  char addr_string[ADDRSTRLEN];
  StunMessage msg;
  memset(&msg, 0, sizeof(msg));

  // Temporarily set nominated_pair for the binding request creation
  IceCandidatePair* saved = agent->nominated_pair;
  agent->nominated_pair = pair;
  agent_create_binding_request(agent, &msg);
  agent->nominated_pair = saved;

  addr_to_string(&pair->remote->addr, addr_string, sizeof(addr_string));
  LOGD("send binding request to %s:%d (priority: %llu)",
       addr_string, pair->remote->addr.port, (unsigned long long)pair->priority);
  agent_socket_send(agent, &pair->remote->addr, msg.buf, msg.size);
}

IceCandidatePair* agent_best_succeeded_pair(Agent* agent) {
  IceCandidatePair* best = NULL;
  for (int i = 0; i < agent->candidate_pairs_num; i++) {
    if (agent->candidate_pairs[i].state == ICE_CANDIDATE_STATE_SUCCEEDED &&
        agent_pair_permitted(agent, agent->candidate_pairs[i].local, agent->candidate_pairs[i].remote) &&
        (best == NULL || agent->candidate_pairs[i].priority > best->priority)) {
      best = &agent->candidate_pairs[i];
    }
  }
  return best;
}

// True if any pair with priority strictly greater than `threshold` is still
// being checked — i.e. a better path might yet succeed.
static int agent_higher_priority_pending(Agent* agent, uint64_t threshold) {
  for (int i = 0; i < agent->candidate_pairs_num; i++) {
    if (agent->candidate_pairs[i].state == ICE_CANDIDATE_STATE_INPROGRESS &&
        agent->candidate_pairs[i].priority > threshold) {
      return 1;
    }
  }
  return 0;
}

void agent_receive_pending(Agent* agent) {
  uint8_t buf[1400];
  int recv_count = 0;
  while (recv_count < 10 && agent_recv(agent, buf, sizeof(buf)) > 0) {
    recv_count++;
  }
}

int agent_connectivity_check(Agent* agent, uint32_t now_ms) {
  int i;
  int inprogress_count = 0;

  // Send binding requests to all in-progress pairs
  for (i = 0; i < agent->candidate_pairs_num; i++) {
    if (agent->candidate_pairs[i].state == ICE_CANDIDATE_STATE_INPROGRESS) {
      inprogress_count++;
      IceCandidatePair* p = &agent->candidate_pairs[i];
      // First check opens the pair's window; then one check per period.
      if (p->conncheck == 0) {
        p->start_ms = now_ms;
      }
      if (p->conncheck == 0 || (uint32_t)(now_ms - p->last_check_ms) >= AGENT_CONNCHECK_PERIOD_MS) {
        agent_send_binding_to_pair(agent, p);
        /* Stagger: pairs that start together do not stay in lockstep. */
        p->last_check_ms = now_ms - (p->conncheck == 0 ? (uint32_t)((i * 7) % AGENT_CONNCHECK_PERIOD_MS) : 0);
        p->conncheck++;
      }
    }
  }

  // Drain pending packets first so responses can flip pairs to SUCCEEDED
  // before we evaluate which pair to commit to.
  agent_receive_pending(agent);

  // Prefer the highest-priority succeeded pair, not whichever happened to
  // succeed first or sits earliest in the (partially unsorted) array. Relay
  // has the lowest priority, so any direct host/prflx/srflx success wins.
  IceCandidatePair* best = agent_best_succeeded_pair(agent);
  if (best != NULL) {
    if (agent->first_success_time == 0) {
      agent->first_success_time = now_ms;
    }
    agent->selected_pair = best;
    agent->nominated_pair = best;

    // Settle window: if a strictly higher-priority pair is still in progress
    // (e.g. the direct path while a relay answered first), don't commit yet —
    // give it a bounded chance to win so we keep media off the relay.
    if (agent_higher_priority_pending(agent, best->priority) &&
        (uint32_t)(now_ms - agent->first_success_time) < AGENT_PAIR_SETTLE_MS) {
      return -1;
    }

    agent->selected_remote_type = (int)best->remote->type;
    LOGI("Selected pair (priority: %llu, remote candidate type: %d)",
         (unsigned long long)best->priority, best->remote->type);
    return 0;
  }

  if (inprogress_count == 0) {
    LOGI("No pairs in progress - total pairs=%d", agent->candidate_pairs_num);
  }
  return -1;
}

int agent_select_candidate_pair(Agent* agent, uint32_t now_ms) {
  int i;
  int inprogress_count = 0;
  int succeeded_count = 0;

  // First pass: count in-progress pairs and time out stale ones. We do NOT
  // commit on the first success here — selection happens after the second
  // pass (below) so a higher-priority pair still has a chance to start and be
  // preferred over a relay that answered first.
  for (i = 0; i < agent->candidate_pairs_num; i++) {
    if (!agent_pair_permitted(agent, agent->candidate_pairs[i].local, agent->candidate_pairs[i].remote))
      agent->candidate_pairs[i].state = ICE_CANDIDATE_STATE_FAILED;
    if (agent->candidate_pairs[i].state == ICE_CANDIDATE_STATE_SUCCEEDED) {
      succeeded_count++;
    } else if (agent->candidate_pairs[i].state == ICE_CANDIDATE_STATE_INPROGRESS) {
      inprogress_count++;
      // The window opens at the pair's first check (agent_connectivity_check).
      if (agent->candidate_pairs[i].conncheck > 0 &&
          (uint32_t)(now_ms - agent->candidate_pairs[i].start_ms) >= AGENT_PAIR_WINDOW_MS) {
        agent->candidate_pairs[i].state = ICE_CANDIDATE_STATE_FAILED;
        inprogress_count--;
        LOGD("Pair %d failed: no reply within %d ms", i, AGENT_PAIR_WINDOW_MS);
      }
    }
  }

  // Second pass: start every frozen pair. Kept running even after a pair has
  // succeeded so a higher-priority (direct) pair still gets started and a
  // chance to win the settle window.
  for (i = 0; i < agent->candidate_pairs_num; i++) {
    if (agent->candidate_pairs[i].state == ICE_CANDIDATE_STATE_FROZEN) {
      agent->candidate_pairs[i].conncheck = 0;
      agent->candidate_pairs[i].state = ICE_CANDIDATE_STATE_INPROGRESS;
      if (agent->nominated_pair == NULL) {
        agent->nominated_pair = &agent->candidate_pairs[i];
      }
      inprogress_count++;
      LOGD("Started pair %d (priority: %llu)", i, (unsigned long long)agent->candidate_pairs[i].priority);
    }
  }

  // Provisionally track the best succeeded pair so outbound checks/sends use
  // it; the actual commit to CONNECTED is gated by agent_connectivity_check.
  IceCandidatePair* best = agent_best_succeeded_pair(agent);
  if (best != NULL) {
    agent->selected_pair = best;
    agent->nominated_pair = best;
  }

  // Return 0 while there's still something to evaluate, -1 only when every
  // pair has failed (no successes and nothing in progress).
  return (succeeded_count > 0 || inprogress_count > 0) ? 0 : -1;
}
