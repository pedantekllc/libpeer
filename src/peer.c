#include <pthread.h>
#include <srtp2/srtp.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "dtls_srtp.h"
#include "peer.h"
#include "sctp.h"
#include "utils.h"

/* Process-wide setup is shared by every user in the process (a unit that serves and views
 * calls this from both paths): the first peer_init sets up, the last peer_deinit tears down. */
static pthread_mutex_t g_peer_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_peer_refs;

static int peer_setup(void) {
  if (srtp_init() != srtp_err_status_ok) {
    LOGE("libsrtp init failed");
    return -1;
  }
  sctp_usrsctp_init();

  /* Initialize shared DTLS certificate once at startup.
   * This certificate is shared across all PeerConnections to work around
   * Firefox bug 1397177 (cannot validate multiple certs with same CN). */
  if (dtls_srtp_init_cert() != 0) {
    LOGE("Failed to initialize shared DTLS certificate");
    sctp_usrsctp_deinit();
    srtp_shutdown();
    return -1;
  }

  return 0;
}

int peer_init() {
  int rc = 0;
  pthread_mutex_lock(&g_peer_mu);
  if (g_peer_refs == 0) rc = peer_setup();
  if (rc == 0) g_peer_refs++;
  pthread_mutex_unlock(&g_peer_mu);
  return rc;
}

void peer_deinit() {
  pthread_mutex_lock(&g_peer_mu);
  if (g_peer_refs > 0 && --g_peer_refs == 0) {
    srtp_shutdown();
    sctp_usrsctp_deinit();
  }
  pthread_mutex_unlock(&g_peer_mu);
}
