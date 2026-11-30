#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#include "rtp.h"
#include "sdp.h"
#include "twcc.h"

/* transport-wide congestion control, offered on every media section: the
 * feedback request for the media payload type and the sequence-number
 * extension that feedback refers to. */
static void sdp_append_transport_cc(char* sdp, int pt) {
  sdp_append(sdp, "a=rtcp-fb:%d transport-cc", pt);
  sdp_append(sdp, "a=extmap:%d %s", RTP_EXT_ID_TRANSPORT_CC, TWCC_EXTMAP_URI);
}

int sdp_find_extmap_id(const char* sdp, const char* uri, uint8_t* id) {
  size_t uri_len = strlen(uri);
  const char* line = sdp;
  while (line && *line) {
    const char* eol = strstr(line, "\r\n");
    size_t len = eol ? (size_t)(eol - line) : strlen(line);
    if (len > 9 && strncmp(line, "a=extmap:", 9) == 0) {
      char* end = NULL;
      long v = strtol(line + 9, &end, 10);
      /* "a=extmap:<id>[/<direction>] <uri>[ <attributes>]" */
      const char* sp = memchr(line, ' ', len);
      if (end != line + 9 && v >= 1 && v <= 14 && sp) {
        const char* u = sp + 1;
        size_t rest = len - (size_t)(u - line);
        if (rest >= uri_len && strncmp(u, uri, uri_len) == 0 && (rest == uri_len || u[uri_len] == ' ')) {
          *id = (uint8_t)v;
          return 1;
        }
      }
    }
    line = eol ? eol + 2 : NULL;
  }
  return 0;
}

int sdp_append(char* sdp, const char* format, ...) {
  va_list argptr;

  va_start(argptr, format);

  if (sdp[0] == '\0') {
    vsnprintf(sdp, CONFIG_SDP_BUFFER_SIZE, format, argptr);
  } else {
    vsnprintf(sdp + strlen(sdp), CONFIG_SDP_BUFFER_SIZE - strlen(sdp), format, argptr);
  }

  if (sdp[strlen(sdp) - 1] != '\n') {
    strcat(sdp, "\r\n");
  }

  va_end(argptr);
  return 0;
}

void sdp_reset(char* sdp) {
  memset(sdp, 0, CONFIG_SDP_BUFFER_SIZE);
}

/* The RTX PT paired with video PT `pt` in a dual-codec offer. */
static int rtx_pt_of(int pt) {
  return rtp_rtx_pt(pt, 1);
}

void sdp_append_h264(char* sdp) {
  sdp_append(sdp, "m=video 9 UDP/TLS/RTP/SAVPF 96");
  sdp_append(sdp, "c=IN IP4 0.0.0.0");
  sdp_append(sdp, "a=rtcp-fb:96 nack");
  sdp_append(sdp, "a=rtcp-fb:96 nack pli");
  sdp_append_transport_cc(sdp, 96);
  sdp_append(sdp, "a=extmap:4 http://www.webrtc.org/experiments/rtp-hdrext/abs-capture-time");
  sdp_append(sdp, "a=extmap:%d %s", RTP_EXT_ID_PLAYOUT_DELAY, RTP_PLAYOUT_DELAY_URI);
  sdp_append(sdp, "a=fmtp:96 profile-level-id=42e01f;level-asymmetry-allowed=1;packetization-mode=1");
  sdp_append(sdp, "a=rtpmap:96 H264/90000");
  sdp_append(sdp, "a=ssrc:1 cname:webrtc-h264");
  sdp_append(sdp, "a=sendrecv");
  sdp_append(sdp, "a=mid:video");
  sdp_append(sdp, "a=rtcp-mux");
}

/* Same as sdp_append_h264 but additionally offers RTX retransmissions
 * (RFC 4588): rtx/90000 with apt=96 on a second SSRC bound to the media SSRC
 * via ssrc-group:FID. Both Chrome and Firefox negotiate and use this by
 * default — their NACKs (which we now answer) drive loss repair in one RTT. */
void sdp_append_h264_rtx(char* sdp) {
  sdp_append(sdp, "m=video 9 UDP/TLS/RTP/SAVPF 96 97");
  sdp_append(sdp, "c=IN IP4 0.0.0.0");
  sdp_append(sdp, "a=rtcp-fb:96 nack");
  sdp_append(sdp, "a=rtcp-fb:96 nack pli");
  sdp_append_transport_cc(sdp, 96);
  sdp_append(sdp, "a=extmap:4 http://www.webrtc.org/experiments/rtp-hdrext/abs-capture-time");
  sdp_append(sdp, "a=extmap:%d %s", RTP_EXT_ID_PLAYOUT_DELAY, RTP_PLAYOUT_DELAY_URI);
  sdp_append(sdp, "a=fmtp:96 profile-level-id=42e01f;level-asymmetry-allowed=1;packetization-mode=1");
  sdp_append(sdp, "a=rtpmap:96 H264/90000");
  sdp_append(sdp, "a=rtpmap:97 rtx/90000");
  sdp_append(sdp, "a=fmtp:97 apt=96");
  sdp_append(sdp, "a=ssrc-group:FID 1 2");
  sdp_append(sdp, "a=ssrc:1 cname:webrtc-h264");
  sdp_append(sdp, "a=ssrc:2 cname:webrtc-h264");
  sdp_append(sdp, "a=sendrecv");
  sdp_append(sdp, "a=mid:video");
  sdp_append(sdp, "a=rtcp-mux");
}

/* Same as sdp_append_h264 but advertises RED (RFC 2198) + ULPFEC (RFC 5109)
 * and sends media RED-encapsulated. One m-line, same SSRC; the browser
 * de-REDs and uses the FEC packets for XOR recovery — the only FEC the
 * big three browsers all support receiving (flexfec is Chrome-only). */
void sdp_append_h264_fec(char* sdp) {
  sdp_append(sdp, "m=video 9 UDP/TLS/RTP/SAVPF 96 118 119");
  sdp_append(sdp, "c=IN IP4 0.0.0.0");
  sdp_append(sdp, "a=rtcp-fb:96 nack");
  sdp_append(sdp, "a=rtcp-fb:96 nack pli");
  sdp_append_transport_cc(sdp, 96);
  sdp_append(sdp, "a=extmap:4 http://www.webrtc.org/experiments/rtp-hdrext/abs-capture-time");
  sdp_append(sdp, "a=extmap:%d %s", RTP_EXT_ID_PLAYOUT_DELAY, RTP_PLAYOUT_DELAY_URI);
  sdp_append(sdp, "a=fmtp:96 profile-level-id=42e01f;level-asymmetry-allowed=1;packetization-mode=1");
  sdp_append(sdp, "a=rtpmap:96 H264/90000");
  sdp_append(sdp, "a=rtpmap:118 red/90000");
  sdp_append(sdp, "a=rtpmap:119 ulpfec/90000");
  sdp_append(sdp, "a=ssrc:1 cname:webrtc-h264");
  sdp_append(sdp, "a=sendrecv");
  sdp_append(sdp, "a=mid:video");
  sdp_append(sdp, "a=rtcp-mux");
}

/* H.265 video m-section (RFC 7798). Same feedback, extmaps and ssrc lines as
 * H.264 on PT_H265; `rtx` adds the RFC 4588 pair (apt=98) and `fec` adds
 * RED + ULPFEC. fmtp carries the RFC 7798 §7.1 receive parameters at their
 * defaults, spelled out the way Chromium offers them (level-id 93 = level 3.1,
 * profile-id 1 = Main, tier-flag 0 = Main tier, tx-mode SRST = single RTP
 * stream/single session); VPS/SPS/PPS travel in-band, so no sprop-* is sent. */
static void sdp_append_h265_section(char* sdp, int rtx, int fec) {
  const char* extra_pts = rtx ? " 97" : (fec ? " 118 119" : "");
  sdp_append(sdp, "m=video 9 UDP/TLS/RTP/SAVPF %d%s", PT_H265, extra_pts);
  sdp_append(sdp, "c=IN IP4 0.0.0.0");
  sdp_append(sdp, "a=rtcp-fb:%d nack", PT_H265);
  sdp_append(sdp, "a=rtcp-fb:%d nack pli", PT_H265);
  sdp_append_transport_cc(sdp, PT_H265);
  sdp_append(sdp, "a=extmap:4 http://www.webrtc.org/experiments/rtp-hdrext/abs-capture-time");
  sdp_append(sdp, "a=extmap:%d %s", RTP_EXT_ID_PLAYOUT_DELAY, RTP_PLAYOUT_DELAY_URI);
  sdp_append(sdp, "a=fmtp:%d level-id=93;profile-id=1;tier-flag=0;tx-mode=SRST", PT_H265);
  sdp_append(sdp, "a=rtpmap:%d H265/90000", PT_H265);
  if (rtx) {
    sdp_append(sdp, "a=rtpmap:%d rtx/90000", PT_RTX);
    sdp_append(sdp, "a=fmtp:%d apt=%d", PT_RTX, PT_H265);
    sdp_append(sdp, "a=ssrc-group:FID 1 2");
  }
  if (fec) {
    sdp_append(sdp, "a=rtpmap:%d red/90000", PT_RED);
    sdp_append(sdp, "a=rtpmap:%d ulpfec/90000", PT_ULPFEC);
  }
  sdp_append(sdp, "a=ssrc:1 cname:webrtc-h265");
  if (rtx) {
    sdp_append(sdp, "a=ssrc:2 cname:webrtc-h265");
  }
  sdp_append(sdp, "a=sendrecv");
  sdp_append(sdp, "a=mid:video");
  sdp_append(sdp, "a=rtcp-mux");
}

void sdp_append_h264_h265(char* sdp, int rtx, int h265_first) {
  const int first = h265_first ? PT_H265 : PT_H264;
  const int second = h265_first ? PT_H264 : PT_H265;
  /* Each codec's RTX PT directly follows it in the m-line: 96 97 98 99. */
  if (rtx) {
    sdp_append(sdp, "m=video 9 UDP/TLS/RTP/SAVPF %d %d %d %d", first, rtx_pt_of(first), second, rtx_pt_of(second));
  } else {
    sdp_append(sdp, "m=video 9 UDP/TLS/RTP/SAVPF %d %d", first, second);
  }
  sdp_append(sdp, "c=IN IP4 0.0.0.0");
  const int pts[2] = {first, second};
  for (int i = 0; i < 2; i++) {
    sdp_append(sdp, "a=rtcp-fb:%d nack", pts[i]);
    sdp_append(sdp, "a=rtcp-fb:%d nack pli", pts[i]);
    sdp_append(sdp, "a=rtcp-fb:%d transport-cc", pts[i]);
  }
  sdp_append(sdp, "a=extmap:%d %s", RTP_EXT_ID_TRANSPORT_CC, TWCC_EXTMAP_URI);
  sdp_append(sdp, "a=extmap:4 http://www.webrtc.org/experiments/rtp-hdrext/abs-capture-time");
  sdp_append(sdp, "a=extmap:%d %s", RTP_EXT_ID_PLAYOUT_DELAY, RTP_PLAYOUT_DELAY_URI);
  for (int i = 0; i < 2; i++) {
    if (pts[i] == PT_H264) {
      sdp_append(sdp, "a=fmtp:96 profile-level-id=42e01f;level-asymmetry-allowed=1;packetization-mode=1");
      sdp_append(sdp, "a=rtpmap:96 H264/90000");
    } else {
      sdp_append(sdp, "a=fmtp:%d level-id=93;profile-id=1;tier-flag=0;tx-mode=SRST", PT_H265);
      sdp_append(sdp, "a=rtpmap:%d H265/90000", PT_H265);
    }
    if (rtx) {
      sdp_append(sdp, "a=rtpmap:%d rtx/90000", rtx_pt_of(pts[i]));
      sdp_append(sdp, "a=fmtp:%d apt=%d", rtx_pt_of(pts[i]), pts[i]);
    }
  }
  if (rtx) sdp_append(sdp, "a=ssrc-group:FID 1 2");
  sdp_append(sdp, "a=ssrc:1 cname:webrtc-video");
  if (rtx) sdp_append(sdp, "a=ssrc:2 cname:webrtc-video");
  sdp_append(sdp, "a=sendrecv");
  sdp_append(sdp, "a=mid:video");
  sdp_append(sdp, "a=rtcp-mux");
}

void sdp_append_h265(char* sdp) {
  sdp_append_h265_section(sdp, 0, 0);
}

void sdp_append_h265_rtx(char* sdp) {
  sdp_append_h265_section(sdp, 1, 0);
}

void sdp_append_h265_fec(char* sdp) {
  sdp_append_h265_section(sdp, 0, 1);
}

void sdp_append_pcma(char* sdp) {
  sdp_append(sdp, "m=audio 9 UDP/TLS/RTP/SAVP 8");
  sdp_append(sdp, "c=IN IP4 0.0.0.0");
  sdp_append(sdp, "a=rtpmap:8 PCMA/8000");
  sdp_append_transport_cc(sdp, 8);
  sdp_append(sdp, "a=ssrc:4 cname:webrtc-pcma");
  sdp_append(sdp, "a=sendrecv");
  sdp_append(sdp, "a=mid:audio");
  sdp_append(sdp, "a=rtcp-mux");
}

void sdp_append_pcmu(char* sdp) {
  sdp_append(sdp, "m=audio 9 UDP/TLS/RTP/SAVP 0");
  sdp_append(sdp, "c=IN IP4 0.0.0.0");
  sdp_append(sdp, "a=rtpmap:0 PCMU/8000");
  sdp_append_transport_cc(sdp, 0);
  sdp_append(sdp, "a=ssrc:5 cname:webrtc-pcmu");
  sdp_append(sdp, "a=sendrecv");
  sdp_append(sdp, "a=mid:audio");
  sdp_append(sdp, "a=rtcp-mux");
}

void sdp_append_opus(char* sdp) {
  sdp_append(sdp, "m=audio 9 UDP/TLS/RTP/SAVP 111");
  sdp_append(sdp, "c=IN IP4 0.0.0.0");
  sdp_append(sdp, "a=rtpmap:111 opus/48000/2");
  sdp_append_transport_cc(sdp, 111);
  sdp_append(sdp, "a=ssrc:6 cname:webrtc-opus");
  sdp_append(sdp, "a=sendrecv");
  sdp_append(sdp, "a=mid:audio");
  sdp_append(sdp, "a=rtcp-mux");
}

void sdp_append_datachannel(char* sdp) {
  sdp_append(sdp, "m=application 50712 UDP/DTLS/SCTP webrtc-datachannel");
  sdp_append(sdp, "c=IN IP4 0.0.0.0");
  sdp_append(sdp, "a=mid:datachannel");
  sdp_append(sdp, "a=sctp-port:5000");
  sdp_append(sdp, "a=max-message-size:262144");
}

void sdp_create(char* sdp, int b_video, int b_audio, int b_datachannel) {
  char bundle[64];
  sdp_append(sdp, "v=0");
  sdp_append(sdp, "o=- 1495799811084970 1495799811084970 IN IP4 0.0.0.0");
  sdp_append(sdp, "s=-");
  sdp_append(sdp, "t=0 0");
  sdp_append(sdp, "a=msid-semantic: iot");
#if ICE_LITE
  sdp_append(sdp, "a=ice-lite");
#endif
  memset(bundle, 0, sizeof(bundle));

  strcat(bundle, "a=group:BUNDLE");
  if (!b_video && !b_audio && !b_datachannel) return; /* a receiver's answer writes its own group */

  if (b_video) {
    strcat(bundle, " video");
  }

  if (b_audio) {
    strcat(bundle, " audio");
  }

  if (b_datachannel) {
    strcat(bundle, " datachannel");
  }

  sdp_append(sdp, bundle);
}

/* ── Receiving a video offer ──────────────────────────────────────────────── */

typedef struct {
  const char* p;
} SdpLines;

/* Next line of `l` without its terminator; 0 at the end. */
static int sdp_next_line(SdpLines* l, const char** line, size_t* len) {
  if (!l->p || !*l->p) return 0;
  const char* eol = l->p;
  while (*eol && *eol != '\n') eol++;
  size_t n = (size_t)(eol - l->p);
  *line = l->p;
  *len = (n > 0 && l->p[n - 1] == '\r') ? n - 1 : n;
  l->p = *eol ? eol + 1 : eol;
  return 1;
}

static int sdp_has_prefix(const char* line, size_t len, const char* prefix) {
  size_t n = strlen(prefix);
  return len >= n && strncmp(line, prefix, n) == 0;
}

/* The decimal number at `s`, or -1. */
static long long sdp_num(const char* s, size_t len, const char** end) {
  size_t i = 0;
  long long v = 0;
  while (i < len && s[i] >= '0' && s[i] <= '9' && i < 11) v = v * 10 + (s[i++] - '0');
  if (i == 0) return -1;
  if (end) *end = s + i;
  return v;
}

void sdp_parse_video_offer(const char* sdp, SdpVideoOffer* out) {
  memset(out, 0, sizeof(*out));
  struct {
    uint8_t pt;
    int has_apt;
    uint8_t apt;
  } rtx[SDP_OFFER_MAX_PTS];
  int n_rtx = 0;
  int in_video = 0, seen_video = 0;
  int fid = 0;
  uint32_t fid_a = 0, fid_b = 0;
  SdpLines l = {sdp};
  const char* line;
  size_t len;
  while (sdp_next_line(&l, &line, &len)) {
    if (sdp_has_prefix(line, len, "m=")) {
      in_video = sdp_has_prefix(line, len, "m=video ") && !seen_video;
      if (in_video) seen_video = 1;
      continue;
    }
    if (!in_video) continue;
    if (sdp_has_prefix(line, len, "a=ssrc-group:FID ")) {
      const char* e;
      long long a = sdp_num(line + 17, len - 17, &e);
      if (a >= 0 && e < line + len) {
        long long b = sdp_num(e + 1, (size_t)(line + len - e - 1), NULL);
        if (b >= 0) {
          fid = 1;
          fid_a = (uint32_t)a;
          fid_b = (uint32_t)b;
        }
      }
    } else if (sdp_has_prefix(line, len, "a=ssrc:")) {
      long long v = sdp_num(line + 7, len - 7, NULL);
      if (v >= 0 && !out->has_media_ssrc) {
        out->has_media_ssrc = 1;
        out->media_ssrc = (uint32_t)v;
      }
    } else if (sdp_has_prefix(line, len, "a=rtpmap:")) {
      const char* e;
      long long pt = sdp_num(line + 9, len - 9, &e);
      if (pt < 0 || pt > 127 || e >= line + len) continue;
      const char* name = e + 1;
      size_t nl = (size_t)(line + len - name);
      if (nl >= 10 && strncmp(name, "H264/90000", 10) == 0 && out->n_media < SDP_OFFER_MAX_PTS) {
        out->media[out->n_media].pt = (uint8_t)pt;
        out->media[out->n_media++].codec = SDP_VIDEO_H264;
      } else if (nl >= 10 && strncmp(name, "H265/90000", 10) == 0 && out->n_media < SDP_OFFER_MAX_PTS) {
        out->media[out->n_media].pt = (uint8_t)pt;
        out->media[out->n_media++].codec = SDP_VIDEO_H265;
      } else if (nl >= 9 && strncmp(name, "rtx/90000", 9) == 0 && n_rtx < SDP_OFFER_MAX_PTS) {
        rtx[n_rtx].pt = (uint8_t)pt;
        rtx[n_rtx].has_apt = 0;
        n_rtx++;
      }
    } else if (sdp_has_prefix(line, len, "a=fmtp:")) {
      const char* e;
      long long pt = sdp_num(line + 7, len - 7, &e);
      if (pt < 0) continue;
      for (const char* q = e; q + 4 <= line + len; q++) {
        if (strncmp(q, "apt=", 4) != 0) continue;
        long long apt = sdp_num(q + 4, (size_t)(line + len - q - 4), NULL);
        for (int i = 0; apt >= 0 && apt <= 127 && i < n_rtx; i++)
          if (rtx[i].pt == pt) {
            rtx[i].has_apt = 1;
            rtx[i].apt = (uint8_t)apt;
          }
        break;
      }
    }
  }
  if (fid) {
    out->has_media_ssrc = 1;
    out->media_ssrc = fid_a;
    out->has_rtx_ssrc = 1;
    out->rtx_ssrc = fid_b;
  }
  for (int i = 0; i < n_rtx; i++)
    if (rtx[i].has_apt) {
      out->rtx[out->n_rtx].pt = rtx[i].pt;
      out->rtx[out->n_rtx++].apt = rtx[i].apt;
    }
}

int sdp_offer_media_pt(const SdpVideoOffer* offer, SdpVideoCodec codec, uint8_t* pt) {
  for (int i = 0; i < offer->n_media; i++)
    if (offer->media[i].codec == codec) {
      *pt = offer->media[i].pt;
      return 1;
    }
  return 0;
}

int sdp_offer_rtx_pt(const SdpVideoOffer* offer, uint8_t apt, uint8_t* pt) {
  for (int i = 0; i < offer->n_rtx; i++)
    if (offer->rtx[i].apt == apt) {
      *pt = offer->rtx[i].pt;
      return 1;
    }
  return 0;
}

/* 1 when the attribute line `a=<name>:<pt> ...` names `pt`, or the wildcard `*`. */
static int sdp_line_names_pt(const char* line, size_t len, size_t prefix, int pt) {
  if (len > prefix && line[prefix] == '*') return 1;
  return sdp_num(line + prefix, len - prefix, NULL) == pt;
}

#define SDP_MAX_SECTIONS 8

typedef struct {
  const char* start; /* the section's first line (its m= line) */
  const char* end;   /* one past its last byte */
  char kind;         /* 'v' video, 'a' audio, 'd' application, 'o' other */
  char mid[64];
  int accepted;
  uint8_t pt;        /* the accepted payload type (video, audio) */
} SdpSection;

/* Split the offer's m-sections in order. */
static int sdp_split_sections(const char* offer, SdpSection* sec) {
  int n = 0;
  SdpLines l = {offer};
  const char* line;
  size_t len;
  while (sdp_next_line(&l, &line, &len)) {
    if (sdp_has_prefix(line, len, "m=")) {
      if (n > 0) sec[n - 1].end = line;
      if (n == SDP_MAX_SECTIONS) return n;
      sec[n].start = line;
      sec[n].end = offer + strlen(offer);
      sec[n].kind = sdp_has_prefix(line, len, "m=video ")         ? 'v'
                    : sdp_has_prefix(line, len, "m=audio ")       ? 'a'
                    : sdp_has_prefix(line, len, "m=application ") ? 'd'
                                                                    : 'o';
      sec[n].mid[0] = '\0';
      sec[n].accepted = 0;
      n++;
    } else if (n > 0 && sdp_has_prefix(line, len, "a=mid:")) {
      snprintf(sec[n - 1].mid, sizeof(sec[n - 1].mid), "%.*s", (int)(len - 6), line + 6);
    }
  }
  return n;
}

/* The offered payload type of the audio codec named `name` (an rtpmap encoding, "opus/48000/2"). */
static int sdp_section_pt_of(const SdpSection* s, const char* name, uint8_t* pt) {
  char buf[SDP_ATTR_LENGTH];
  SdpLines l = {s->start};
  const char* line;
  size_t len;
  while (sdp_next_line(&l, &line, &len) && line < s->end) {
    if (!sdp_has_prefix(line, len, "a=rtpmap:")) continue;
    const char* e;
    long long v = sdp_num(line + 9, len - 9, &e);
    if (v < 0 || v > 127 || e >= line + len) continue;
    snprintf(buf, sizeof(buf), "%.*s", (int)(line + len - e - 1), e + 1);
    if (strncmp(buf, name, strlen(name)) == 0) {
      *pt = (uint8_t)v;
      return 1;
    }
  }
  return 0;
}

int sdp_append_recv_answer(char* sdp, const char* offer, SdpVideoCodec codec, uint32_t local_ssrc,
                           int accept_datachannel, const char* audio_rtpmap) {
  SdpVideoOffer o;
  sdp_parse_video_offer(offer, &o);
  uint8_t media_pt, rtx_pt;
  if (!sdp_offer_media_pt(&o, codec, &media_pt)) return -1;
  const int has_rtx = sdp_offer_rtx_pt(&o, media_pt, &rtx_pt);

  SdpSection sec[SDP_MAX_SECTIONS];
  const int n = sdp_split_sections(offer, sec);
  int video_i = -1, audio_i = -1, app_i = -1;
  for (int i = 0; i < n; i++) {
    if (sec[i].kind == 'v' && video_i < 0) {
      video_i = i;
      sec[i].accepted = 1;
      sec[i].pt = media_pt;
    } else if (sec[i].kind == 'a' && audio_i < 0 && audio_rtpmap && sdp_section_pt_of(&sec[i], audio_rtpmap, &sec[i].pt)) {
      audio_i = i;
      sec[i].accepted = 1;
    } else if (sec[i].kind == 'd' && app_i < 0 && accept_datachannel) {
      app_i = i;
      sec[i].accepted = 1;
    }
  }
  if (video_i < 0) return -1;

  /* The bundle lists the accepted sections' mids in the offer's order. */
  char group[SDP_ATTR_LENGTH] = "a=group:BUNDLE";
  int any_mid = 0;
  for (int i = 0; i < n; i++)
    if (sec[i].accepted && sec[i].mid[0] && strlen(group) + strlen(sec[i].mid) + 2 < sizeof(group)) {
      strcat(group, " ");
      strcat(group, sec[i].mid);
      any_mid = 1;
    }
  if (any_mid) sdp_append(sdp, "%s", group);

  for (int i = 0; i < n; i++) {
    SdpLines l = {sec[i].start};
    const char* line;
    size_t len;
    if (!sec[i].accepted) { /* m=<media> <port> <proto> <fmt>... -> port 0, first fmt only */
      char media[16], proto[48], fmt[32];
      int port;
      if (!sdp_next_line(&l, &line, &len) || sscanf(line + 2, "%15s %d %47s %31s", media, &port, proto, fmt) != 4) continue;
      sdp_append(sdp, "m=%s 0 %s %s", media, proto, fmt);
      sdp_append(sdp, "c=IN IP4 0.0.0.0");
      if (sec[i].mid[0]) sdp_append(sdp, "a=mid:%s", sec[i].mid);
      continue;
    }
    if (sec[i].kind == 'd') {
      sdp_append(sdp, "m=application 9 UDP/DTLS/SCTP webrtc-datachannel");
      sdp_append(sdp, "c=IN IP4 0.0.0.0");
      if (sec[i].mid[0]) sdp_append(sdp, "a=mid:%s", sec[i].mid);
      sdp_append(sdp, "a=sctp-port:5000");
      sdp_append(sdp, "a=max-message-size:262144");
      continue;
    }
    const int is_video = sec[i].kind == 'v';
    const int keep_rtx = is_video && has_rtx;
    const int pt = sec[i].pt;
    if (keep_rtx)
      sdp_append(sdp, "m=video 9 UDP/TLS/RTP/SAVPF %d %d", pt, rtx_pt);
    else
      sdp_append(sdp, "m=%s 9 UDP/TLS/RTP/SAVPF %d", is_video ? "video" : "audio", pt);
    sdp_append(sdp, "c=IN IP4 0.0.0.0");
    sdp_next_line(&l, &line, &len); /* the m= line */
    while (sdp_next_line(&l, &line, &len) && line < sec[i].end) {
      if (sdp_has_prefix(line, len, "a=rtcp-fb:") &&
          (sdp_line_names_pt(line, len, 10, pt) || (keep_rtx && sdp_line_names_pt(line, len, 10, rtx_pt)))) {
        sdp_append(sdp, "%.*s", (int)len, line);
      } else if (sdp_has_prefix(line, len, "a=rtpmap:") || sdp_has_prefix(line, len, "a=fmtp:")) {
        size_t prefix = sdp_has_prefix(line, len, "a=rtpmap:") ? 9 : 7;
        if (sdp_line_names_pt(line, len, prefix, pt) || (keep_rtx && sdp_line_names_pt(line, len, prefix, rtx_pt)))
          sdp_append(sdp, "%.*s", (int)len, line);
      } else if (is_video && sdp_has_prefix(line, len, "a=extmap:")) {
        const char* e;
        long long id = sdp_num(line + 9, len - 9, &e);
        const char* sp = memchr(line, ' ', len);
        if (id >= 0 && sp) sdp_append(sdp, "a=extmap:%lld %.*s", id, (int)(line + len - sp - 1), sp + 1);
      }
    }
    sdp_append(sdp, "a=recvonly");
    if (sec[i].mid[0]) sdp_append(sdp, "a=mid:%s", sec[i].mid);
    sdp_append(sdp, "a=rtcp-mux");
    if (is_video) sdp_append(sdp, "a=ssrc:%u cname:wall-viewer", (unsigned)local_ssrc);
  }
  return 0;
}
