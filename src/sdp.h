#ifndef SDP_H_
#define SDP_H_

#include <stdint.h>
#include <string.h>
#include "config.h"

#define SDP_ATTR_LENGTH 128

#ifndef ICE_LITE
#define ICE_LITE 0
#endif

void sdp_append_h264(char* sdp);
void sdp_append_h264_fec(char* sdp);
void sdp_append_h264_rtx(char* sdp);

void sdp_append_h265(char* sdp);
void sdp_append_h265_fec(char* sdp);
void sdp_append_h265_rtx(char* sdp);

/* One m=video section offering both codecs (H.264 PT 96, H.265 PT 98) on the one SSRC;
 * `rtx` adds an RTX pair per codec (97 apt=96, 99 apt=98). `h265_first` lists H.265
 * first. No RED/ULPFEC variant: FEC sessions offer one codec. */
void sdp_append_h264_h265(char* sdp, int rtx, int h265_first);

void sdp_append_pcma(char* sdp);

void sdp_append_pcmu(char* sdp);

void sdp_append_opus(char* sdp);

void sdp_append_datachannel(char* sdp);

void sdp_create(char* sdp, int b_video, int b_audio, int b_datachannel);

int sdp_append(char* sdp, const char* format, ...);

void sdp_reset(char* sdp);

/* Find the one-byte extension id the SDP maps to `uri` (a=extmap line).
 * Returns 1 and sets *id, or 0 when the SDP carries no such mapping. */
int sdp_find_extmap_id(const char* sdp, const char* uri, uint8_t* id);

/* ── Receiving a video offer ──────────────────────────────────────────────── */

typedef enum { SDP_VIDEO_H264 = 0, SDP_VIDEO_H265 } SdpVideoCodec;

#define SDP_OFFER_MAX_PTS 8

/* What a receiver needs from the offer's first video section. */
typedef struct {
  int has_media_ssrc;
  uint32_t media_ssrc; /* the first a=ssrc, or the first SSRC of an ssrc-group:FID */
  int has_rtx_ssrc;
  uint32_t rtx_ssrc; /* the second SSRC of ssrc-group:FID */
  struct {
    uint8_t pt;
    SdpVideoCodec codec;
  } media[SDP_OFFER_MAX_PTS];
  int n_media;
  struct {
    uint8_t pt;
    uint8_t apt; /* the media PT this RTX PT retransmits (fmtp apt=) */
  } rtx[SDP_OFFER_MAX_PTS];
  int n_rtx; /* only RTX PTs whose fmtp names an apt */
} SdpVideoOffer;

void sdp_parse_video_offer(const char* sdp, SdpVideoOffer* out);

/* The first offered media PT of `codec`: 1 and *pt, or 0 when the offer has none. */
int sdp_offer_media_pt(const SdpVideoOffer* offer, SdpVideoCodec codec, uint8_t* pt);

/* The RTX PT the offer pairs with media PT `apt`: 1 and *pt, or 0. */
int sdp_offer_rtx_pt(const SdpVideoOffer* offer, uint8_t apt, uint8_t* pt);

/* Append the receiver's answer for the offer's video section (and a rejected section for each
 * other offered media): `recvonly`, the offered PT of `codec` with its feedback, fmtp and RTX
 * pair (apt kept), and every offered header extension without its direction. The sender's
 * SSRC lines are not repeated. With `accept_datachannel` the offered application section is
 * accepted in place (same mid, in the bundle) instead of rejected; with `audio_rtpmap` (an rtpmap
 * encoding such as "opus/48000/2", NULL for none) the offered audio section is accepted in place
 * with that codec's payload type, else rejected. 0 on success, -1 when the offer has no video section offering
 * `codec`. */
int sdp_append_recv_answer(char* sdp, const char* offer, SdpVideoCodec codec, uint32_t local_ssrc,
                           int accept_datachannel, const char* audio_rtpmap);

#endif  // SDP_H_
