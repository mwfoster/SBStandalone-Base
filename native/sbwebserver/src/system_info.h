/* System overview JSON builder for the management UI. */
#ifndef SB_SYSTEM_INFO_H
#define SB_SYSTEM_INFO_H
#include <stddef.h>
/** Writes the overview JSON document into a caller buffer. */
void system_json(char *, size_t);
#endif
