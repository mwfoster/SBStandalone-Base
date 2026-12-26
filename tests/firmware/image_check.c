/* Host/QEMU driver for read-only firmware validation; never installs images. */
#include "firmware_image.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/**
 * @brief Compares firmware versions or validates a firmware image fixture.
 *
 * "compare A B" prints the firmware_version_compare() result. Otherwise the
 * three arguments are passed to firmware_image_validate() (the third parsed
 * as an unsigned size) and the version, kernel size and root size are
 * printed. Read-only; never installs anything.
 *
 * @param argc Argument count; must be 4.
 * @param argv Either "compare", version A, version B; or the three
 *             validation arguments.
 * @return 0 on success; 1 when validation fails (error on stderr); 2 on bad
 *         usage or an unparsable version.
 */
int main(int argc, char **argv)
{
	if (argc == 4 && !strcmp(argv[1], "compare")) {
		int result;
		if (!firmware_version_compare(argv[2], argv[3], &result))
			return 2;
		printf("%d\n", result);
		return 0;
	}
	if (argc != 4)
		return 2;
	FirmwareImage image;
	char error[256];
	if (!firmware_image_validate(argv[1],
				     argv[2],
				     (unsigned)atoi(argv[3]),
				     &image,
				     error,
				     sizeof error)) {
		fprintf(stderr, "%s\n", error);
		return 1;
	}
	printf("%s %u %u\n", image.version, image.kernel_size, image.root_size);
	return 0;
}
