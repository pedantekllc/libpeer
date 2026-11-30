#include <errno.h>
#include <string.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#include "config.h"

#if CONFIG_USE_LWIP
#include "lwip/ip_addr.h"
#include "lwip/netdb.h"
#include "lwip/netif.h"
#include "lwip/sys.h"
#else
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <sys/ioctl.h>
#endif

#include "ports.h"
#include "utils.h"

#if !CONFIG_USE_LWIP
int ports_pick_host_addr(const struct ifaddrs* ifaddr, Address* addr, const char* iface_prefix,
                         const char* bind_ip) {
  /* An IPv4 link-local address (169.254/16) is reachable only on its own link, so
   * a routable address of the same pick wins; link-local is the candidate only when
   * nothing else matches. */
  const struct ifaddrs* link_local = NULL;
  const struct ifaddrs* ifa;
  for (ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
    if (ifa->ifa_addr == NULL) {
      continue;
    }

    if (ifa->ifa_addr->sa_family != addr->family) {
      continue;
    }

    if (iface_prefix && strlen(iface_prefix) > 0) {
      if (strncmp(ifa->ifa_name, iface_prefix, strlen(iface_prefix)) != 0) {
        continue;
      }

    } else {
      if ((ifa->ifa_flags & IFF_UP) == 0) {
        continue;
      }

      if ((ifa->ifa_flags & IFF_RUNNING) == 0) {
        continue;
      }

      if ((ifa->ifa_flags & IFF_LOOPBACK) == IFF_LOOPBACK) {
        continue;
      }
    }

    if (bind_ip && ifa->ifa_addr->sa_family == AF_INET) {
      char ipstr[INET_ADDRSTRLEN];
      struct sockaddr_in* sin = (struct sockaddr_in*)ifa->ifa_addr;
      inet_ntop(AF_INET, &sin->sin_addr, ipstr, sizeof(ipstr));
      if (strcmp(ipstr, bind_ip) != 0) continue;
    }

    if (ifa->ifa_addr->sa_family == AF_INET) {
      const uint32_t ip = ntohl(((const struct sockaddr_in*)ifa->ifa_addr)->sin_addr.s_addr);
      if ((ip & 0xFFFF0000u) == 0xA9FE0000u) {
        if (!link_local) link_local = ifa;
        continue;
      }
    }
    break;
  }
  if (!ifa) ifa = link_local;
  if (!ifa) return 0;
  switch (ifa->ifa_addr->sa_family) {
    case AF_INET6:
      memcpy(&addr->sin6, ifa->ifa_addr, sizeof(struct sockaddr_in6));
      break;
    case AF_INET:
    default:
      memcpy(&addr->sin, ifa->ifa_addr, sizeof(struct sockaddr_in));
      break;
  }
  return 1;
}
#endif

int ports_get_host_addr(Address* addr, const char* iface_prefix) {
  int ret = 0;

#if CONFIG_USE_LWIP
  struct netif* netif;
  int i;
  for (netif = netif_list; netif != NULL; netif = netif->next) {
    switch (addr->family) {
      case AF_INET6:
        for (i = 0; i < LWIP_IPV6_NUM_ADDRESSES; i++) {
          if (!ip6_addr_isany(netif_ip6_addr(netif, i))) {
            memcpy(&addr->sin6.sin6_addr, netif_ip6_addr(netif, i), 16);
            ret = 1;
            break;
          }
        }
        break;
      case AF_INET:
      default:
        if (!ip_addr_isany(&netif->ip_addr)) {
          memcpy(&addr->sin.sin_addr, &netif->ip_addr.u_addr.ip4, 4);
          ret = 1;
        }
        break;
    }

    if (ret) {
      break;
    }
  }
#else

  struct ifaddrs* ifaddr;

  if (getifaddrs(&ifaddr) == -1) {
    LOGE("getifaddrs failed: %s", strerror(errno));
    return -1;
  }

  /* Optional ICE host-candidate filter: pin candidate gathering to a single
   * local IP. Set LIBPEER_BIND_IP=10.42.0.1 to force the eth path on a host
   * with both eth and wlan in the same DNS-resolvable space (the Pi/Mac
   * lab setup we benchmark on). Without it, ICE picks whichever interface
   * getifaddrs returns first — which is typically the WiFi link on a Pi 3
   * B+, silently sending bulk traffic over the slower link even when the
   * intended TCP rendezvous targeted the eth address. */
  ret = ports_pick_host_addr(ifaddr, addr, iface_prefix, getenv("LIBPEER_BIND_IP"));
  freeifaddrs(ifaddr);
#endif
  return ret;
}

int ports_resolve_addr(const char* host, Address* addr) {
  char addr_string[ADDRSTRLEN];
  int ret = -1;
  struct addrinfo hints, *res, *p;
  int status;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;

  if ((status = getaddrinfo(host, NULL, &hints, &res)) != 0) {
    LOGE("getaddrinfo error: %d\n", status);
    return ret;
  }

  // TODO: Support for IPv6
  addr_set_family(addr, AF_INET);
  for (p = res; p != NULL; p = p->ai_next) {
    if (p->ai_family == addr->family) {
      switch (addr->family) {
        case AF_INET6:
          memcpy(&addr->sin6, p->ai_addr, sizeof(struct sockaddr_in6));
          break;
        case AF_INET:
        default:
          memcpy(&addr->sin, p->ai_addr, sizeof(struct sockaddr_in));
          break;
      }
      ret = 0;
    }
  }

  addr_to_string(addr, addr_string, sizeof(addr_string));
  LOGI("Resolved %s -> %s", host, addr_string);
  freeaddrinfo(res);
  return ret;
}

uint32_t ports_get_epoch_time() {
  struct timeval tv;
  gettimeofday(&tv, NULL);
  return (uint32_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

void ports_sleep_ms(int ms) {
#if CONFIG_USE_LWIP
  sys_msleep(ms);
#else
  usleep(ms * 1000);
#endif
}
