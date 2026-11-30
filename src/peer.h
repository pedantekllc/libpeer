#ifndef PEER_H_
#define PEER_H_

#ifdef __cplusplus
extern "C" {
#endif

#include "peer_connection.h"
#include "peer_signaling.h"

/* Reference counted: each successful peer_init is paired with one peer_deinit; the first
 * sets up SRTP, SCTP and the shared DTLS certificate and the last tears them down. */
int peer_init();

void peer_deinit();

#ifdef __cplusplus
}
#endif

#endif  // PEER_H_
