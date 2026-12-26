/* Host/QEMU driver for the repository's transactional upstream catalog merge.
 */
#define _POSIX_C_SOURCE 200809L
#include "repository.h"
#include <stdio.h>
#include <stdlib.h>

/**
 * @brief Merges a catalog fixture file and prints the changed-entry count.
 *
 * Reads at most 16385 bytes of argv[1] and passes them to
 * repo_merge_catalog(); never contacts a server.
 *
 * @param argc Argument count; must be 2.
 * @param argv argv[1] is the path of the catalog fixture.
 * @return 0 after printing the number of changed entries; 1 when reading
 *         fails or the merge is rejected; 2 on bad usage or unopenable file.
 */
int main(int argc, char **argv)
{
	char input[16385], error[128];
	int changed = 0;
	if (argc != 2)
		return 2;
	FILE *stream = fopen(argv[1], "rb");
	if (!stream)
		return 2;
	size_t length = fread(input, 1, sizeof input, stream);
	int failed = ferror(stream);
	fclose(stream);
	if (failed ||
	    repo_merge_catalog(input, length, &changed, error, sizeof error)) {
		fputs("merge rejected\n", stderr);
		return 1;
	}
	printf("%d\n", changed);
	return 0;
}
