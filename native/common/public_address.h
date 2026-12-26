/* Shared public IPv4 policy for image fetches; no DNS or socket operations. */
#ifndef SB_PUBLIC_ADDRESS_H
#define SB_PUBLIC_ADDRESS_H
#include <stdint.h>

/**
 * @brief Checks whether an IPv4 address is publicly routable.
 *
 * Rejects 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.0/16
 * (wider than the reserved 192.0.0/24), 192.88.99/24, 192.168/16,
 * 198.18/15, 198.51.100/24, 203.0.113/24 and everything from 224/4 up
 * (multicast and reserved).
 *
 * @param p The four address bytes in network order.
 * @return 1 for a public address, 0 for a local, private, reserved,
 *         documentation or multicast address.
 */
static int sb_public_ipv4(const unsigned char *p)
{
	if (!p[0] || p[0] == 10 || p[0] == 127 || p[0] >= 224)
		return 0;
	if (p[0] == 100 && p[1] >= 64 && p[1] <= 127)
		return 0;
	if (p[0] == 169 && p[1] == 254)
		return 0;
	if (p[0] == 172 && p[1] >= 16 && p[1] <= 31)
		return 0;
	if (p[0] == 192 &&
	    (p[1] == 168 || p[1] == 0 || (p[1] == 88 && p[2] == 99)))
		return 0;
	if (p[0] == 198 &&
	    (p[1] == 18 || p[1] == 19 || (p[1] == 51 && p[2] == 100)))
		return 0;
	if (p[0] == 203 && p[1] == 0 && p[2] == 113)
		return 0;
	return 1;
}
#endif
