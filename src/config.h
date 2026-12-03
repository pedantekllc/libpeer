#ifndef CONFIG_H_
#define CONFIG_H_

#define SCTP_MTU (1200)
#define CONFIG_MTU (1300)

#ifndef CONFIG_USE_LWIP
#define CONFIG_USE_LWIP 0
#endif

#ifndef CONFIG_MBEDTLS_DEBUG
#define CONFIG_MBEDTLS_DEBUG 0
#endif

#ifndef CONFIG_MBEDTLS_2_X
#define CONFIG_MBEDTLS_2_X 0
#endif

/* The DTLS certificate is a self-signed ECDSA P-256 certificate. A PEM of one
 * is under 600 bytes; this is the buffer it is written into and parsed from. */
#define DTLS_CERT_PEM_BUFFER_SIZE 1024

/* The certificate's validity window (X.509 UTCTime, so it ends before 2050).
 * It starts well before any device is built so a device whose clock has not
 * synced yet still produces a certificate a strict verifier accepts, and it
 * ends after the product's life. */
#define DTLS_CERT_NOT_BEFORE "20200101000000"
#define DTLS_CERT_NOT_AFTER "20491231235959"

#ifndef CONFIG_USE_USRSCTP
#define CONFIG_USE_USRSCTP 1
#endif

#ifndef CONFIG_SDP_BUFFER_SIZE
#define CONFIG_SDP_BUFFER_SIZE 8096
#endif

#ifndef CONFIG_MQTT_BUFFER_SIZE
#define CONFIG_MQTT_BUFFER_SIZE 4096
#endif

#ifndef CONFIG_HTTP_BUFFER_SIZE
#define CONFIG_HTTP_BUFFER_SIZE 4096
#endif

#ifndef CONFIG_TLS_READ_TIMEOUT
#define CONFIG_TLS_READ_TIMEOUT 3000
#endif

#ifndef CONFIG_KEEPALIVE_TIMEOUT
#define CONFIG_KEEPALIVE_TIMEOUT 10000
#endif

/* Consent checks (agent_consent_tick). The browser's own checks arrive about
 * every 2.5 s, so a silence threshold at that cadence would fire on most
 * healthy gaps; 3500 ms sits a full cadence plus jitter above it and still
 * leaves room for several retries before CONFIG_KEEPALIVE_TIMEOUT. */
#ifndef CONFIG_CONSENT_SILENCE_MS
#define CONFIG_CONSENT_SILENCE_MS 3500
#endif

#ifndef CONFIG_CONSENT_RETRY_MS
#define CONFIG_CONSENT_RETRY_MS 1000
#endif

#ifndef CONFIG_AUDIO_DURATION
#define CONFIG_AUDIO_DURATION 20
#endif

#ifndef CONFIG_MAX_NALU_SIZE
#define CONFIG_MAX_NALU_SIZE (2 * 1024 * 1024)  // 2MB — must hold one whole H.264 NALU; a 4K IDR (RTSP-ingest gateway) is hundreds of KB, far over the old 10KB
#endif

#define CONFIG_IPV6 0
// empty will use first active interface
#define CONFIG_IFACE_PREFIX ""

#define LOG_LEVEL LEVEL_INFO
#ifndef LOG_REDIRECT
#define LOG_REDIRECT 0
#endif

// Disable MQTT and HTTP signaling
// #define DISABLE_PEER_SIGNALING 1

#endif  // CONFIG_H_
