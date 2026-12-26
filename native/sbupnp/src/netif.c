/* Network interface selection for sbupnp: picks the LAN interface for SSDP
 * and counts failed presence checks so the supervisor can restart sbupnp. */
#define _GNU_SOURCE
#include "netif.h"
#include "core.h"
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>

/**
 * @brief Tells whether an interface may carry sbupnp's SSDP traffic.
 *
 * The interface must be up and multicast-capable, not loopback or
 * point-to-point, and not a tunnel (tun, tap, wg, tailscale), so OpenVPN and
 * routed overlays never become the SSDP LAN. Its address must pass the UPnP
 * URL policy (private or link-local IPv4).
 *
 * @param name Interface name.
 * @param flags Interface flags (IFF_*).
 * @param ipv4 Interface address in dotted-quad form.
 * @return 1 when allowed, 0 otherwise or when an argument is NULL.
 */
int sbupnp_interface_allowed(const char *name, unsigned flags, const char *ipv4)
{
	char url[64];
	if (!name || !ipv4 || !(flags & IFF_UP) || !(flags & IFF_MULTICAST) ||
	    (flags & (IFF_LOOPBACK | IFF_POINTOPOINT)))
		return 0;
	/* OpenVPN and common routed overlays must never become the SSDP LAN. */
	const char *tunnels[] = {"tun", "tap", "wg", "tailscale"};
	for (unsigned i = 0; i < sizeof tunnels / sizeof *tunnels; i++)
		if (!strncmp(name, tunnels[i], strlen(tunnels[i])))
			return 0;
	if (snprintf(url, sizeof url, "http://%s:49152/", ipv4) >=
	    (int)sizeof url)
		return 0;
	return sbupnp_url(url, NULL);
}

/**
 * @brief Finds the first allowed IPv4 interface, optionally by name.
 *
 * @param requested Interface name to require, or NULL to accept any allowed
 *                  interface.
 * @param name Receives the chosen interface name.
 * @param capacity Size of name in bytes.
 * @return 1 when an interface was found, 0 otherwise.
 */
int sbupnp_choose_interface(const char *requested, char *name, size_t capacity)
{
	struct ifaddrs *addresses = NULL;
	int found = 0;
	if (!name || !capacity || getifaddrs(&addresses))
		return 0;
	for (struct ifaddrs *p = addresses; p; p = p->ifa_next) {
		char ip[INET_ADDRSTRLEN];
		if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET ||
		    (requested && strcmp(requested, p->ifa_name)) ||
		    !inet_ntop(AF_INET,
			       &((struct sockaddr_in *)p->ifa_addr)->sin_addr,
			       ip,
			       sizeof ip) ||
		    !sbupnp_interface_allowed(p->ifa_name, p->ifa_flags, ip))
			continue;
		if (strlen(p->ifa_name) >= capacity)
			continue;
		strcpy(name, p->ifa_name);
		found = 1;
		break;
	}
	freeifaddrs(addresses);
	return found;
}

/**
 * @brief Counts consecutive failed interface presence checks.
 *
 * Used by the 5-second interface check. A successful check resets the
 * count; the count stops at SBUPNP_IFACE_MAX_FAILURES.
 *
 * @param failures Failure counter, updated in place; NULL returns 0.
 * @param present Non-zero when the interface is present.
 * @return Non-zero once SBUPNP_IFACE_MAX_FAILURES consecutive checks failed,
 *         meaning the daemon must exit for a supervisor restart instead of
 *         wedging in place; 0 otherwise.
 */
int sbupnp_iface_account(unsigned *failures, int present)
{
	if (!failures)
		return 0;
	if (present) {
		*failures = 0;
		return 0;
	}
	if (*failures < SBUPNP_IFACE_MAX_FAILURES)
		(*failures)++;
	return *failures >= SBUPNP_IFACE_MAX_FAILURES;
}
