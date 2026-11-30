#ifndef ICE_H_
#define ICE_H_

#include <stdlib.h>
#include <time.h>

#include "address.h"
#include "stun.h"

#define ICE_UFRAG_LENGTH 256
#define ICE_UPWD_LENGTH 256

typedef enum IceCandidateState {

  ICE_CANDIDATE_STATE_FROZEN,
  ICE_CANDIDATE_STATE_WAITING,
  ICE_CANDIDATE_STATE_INPROGRESS,
  ICE_CANDIDATE_STATE_SUCCEEDED,
  ICE_CANDIDATE_STATE_FAILED,

} IceCandidateState;

typedef enum IceCandidateType {

  ICE_CANDIDATE_TYPE_HOST,
  ICE_CANDIDATE_TYPE_SRFLX,
  ICE_CANDIDATE_TYPE_PRFLX,
  ICE_CANDIDATE_TYPE_RELAY,

} IceCandidateType;

/* Which ICE paths a connection may use. PEER_PATH_ANY: every candidate type. PEER_PATH_DIRECT:
 * host and server-reflexive, never a relay. PEER_PATH_LAN_ONLY: host only. */
typedef enum {
  PEER_PATH_ANY = 0,
  PEER_PATH_DIRECT,
  PEER_PATH_LAN_ONLY,
} PeerPathPolicy;

typedef struct IceCandidate IceCandidate;

struct IceCandidate {
  char foundation[32 + 1];
  int component;
  uint32_t priority;
  char transport[32 + 1];
  IceCandidateType type;
  IceCandidateState state;
  Address addr;
  Address raddr;
};

typedef struct IceCandidatePair IceCandidatePair;

struct IceCandidatePair {
  IceCandidateState state;
  IceCandidate* local;
  IceCandidate* remote;
  int conncheck;          /* checks sent                              */
  uint32_t start_ms;      /* first check; opens the pair's window     */
  uint32_t last_check_ms;
  uint64_t priority;
};

void ice_candidate_create(IceCandidate* ice_candidate, int foundation, IceCandidateType type, Address* addr);

void ice_candidate_to_description(IceCandidate* candidate, char* description, int length);

// Parses one `a=candidate:` line into `candidate`.
// Returns 0 on success, -1 on parse failure/unsupported candidate.
// Returns 1 for an mDNS-obfuscated (".local") host candidate: `candidate` is
// complete except for its IP, and the .local name is copied into
// `mdns_hostname` for the caller to resolve asynchronously (mdns_async_* +
// agent_queue_mdns_candidate). Resolving inline here would block the signaling
// reactor for up to MDNS_TOTAL_TIMEOUT_MS per candidate — and off-LAN the
// resolve can never succeed, so the stall is pure damage.
int ice_candidate_from_description(IceCandidate* candidate, char* description, char* end,
                                   char* mdns_hostname, size_t mdns_hostname_size);

int ice_candidate_get_local_address(IceCandidate* candidate, Address* address);

#endif  // ICE_H_
