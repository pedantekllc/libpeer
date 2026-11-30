#ifndef PORTS_H_
#define PORTS_H_

#include <stdlib.h>
#include "address.h"
#include "config.h"

int ports_resolve_addr(const char* host, Address* addr);

int ports_resolve_mdns_host(const char* host, Address* addr);

int ports_get_host_addr(Address* addr, const char* iface_prefix);

#if !CONFIG_USE_LWIP
struct ifaddrs;
/* The host candidate address from an interface list: the first up, running,
 * non-loopback address of addr->family (or of the interface named by
 * iface_prefix, or exactly bind_ip when set), preferring any other address over
 * an IPv4 link-local one. 1 when one was found. */
int ports_pick_host_addr(const struct ifaddrs* list, Address* addr, const char* iface_prefix,
                         const char* bind_ip);
#endif

uint32_t ports_get_epoch_time();

void ports_sleep_ms(int ms);

#endif  // PORTS_H_
