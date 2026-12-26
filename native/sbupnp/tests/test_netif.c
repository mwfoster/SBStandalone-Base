/* Host test for sbupnp interface selection and presence-failure accounting;
 * also prints the interface that would be chosen on this machine. */
#define _GNU_SOURCE
#include "netif.h"
#include <assert.h>
#include <net/if.h>
#include <stdio.h>

/**
 * @brief Checks the interface rules and failure counter, then picks an
 *        interface.
 *
 * Fixed cases are checked with assert(). Afterwards the real interfaces are
 * scanned and the chosen name is printed to stdout.
 *
 * @param argc Number of command-line arguments.
 * @param argv argv[1], when given, names the interface to require.
 * @return 0 when an eligible interface was found and printed, 1 otherwise.
 */
int main(int argc, char **argv)
{
	unsigned up = IFF_UP | IFF_MULTICAST;
	assert(sbupnp_interface_allowed("wlan0", up, "192.168.1.78"));
	assert(sbupnp_interface_allowed("br0", up, "10.0.0.2"));
	assert(!sbupnp_interface_allowed("tun0", up, "10.8.0.2"));
	assert(!sbupnp_interface_allowed(
		"vpn0", up | IFF_POINTOPOINT, "10.8.0.2"));
	assert(!sbupnp_interface_allowed("lo", up | IFF_LOOPBACK, "127.0.0.1"));
	assert(!sbupnp_interface_allowed("eth0", up, "8.8.8.8"));
	assert(!sbupnp_interface_allowed("eth0", IFF_MULTICAST, "192.168.1.2"));
	unsigned fails = 0;
	assert(!sbupnp_iface_account(&fails, 1) && fails == 0);
	for (unsigned i = 1; i < SBUPNP_IFACE_MAX_FAILURES; i++)
		assert(!sbupnp_iface_account(&fails, 0) && fails == i);
	assert(sbupnp_iface_account(&fails, 0) &&
	       fails == SBUPNP_IFACE_MAX_FAILURES);
	assert(sbupnp_iface_account(&fails, 0));
	assert(!sbupnp_iface_account(&fails, 1) && fails == 0);
	assert(!sbupnp_iface_account(NULL, 0));
	char name[IF_NAMESIZE];
	if (!sbupnp_choose_interface(
		    argc > 1 ? argv[1] : NULL, name, sizeof name))
		return 1;
	puts(name);
	return 0;
}
