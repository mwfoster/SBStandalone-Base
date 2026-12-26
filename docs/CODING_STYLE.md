# C/C++ coding style

All first-party C and C++ code (everything outside `third_party/`) follows
the **Linux kernel coding style**, enforced by the repository
[`.clang-format`](../.clang-format), and documents every function with
**Doxygen** comments. CI rejects changes that break either rule.

## Formatting

- Tabs for indentation, displayed 8 columns wide. Lines are at most 80 columns.
- Linux brace placement: a function's opening brace goes on its own line. Every other brace stays on the line of its statement.
- One statement per line. No dense one-line blocks.
- `#include` order is meaningful in several files (for example `_GNU_SOURCE`, `portal_tls_config.h`), so clang-format leaves it alone.

Format before committing (clang-format 18):

```sh
scripts/format-c.sh          # rewrite files in place
scripts/format-c.sh --check  # what CI runs
```

## Function documentation

Every function definition carries a Doxygen block directly above it. This applies to static helpers, `static inline` header functions, tests and `main` alike.

```c
/**
 * @brief One sentence saying what the function does.
 *
 * Optional paragraph: preconditions, ownership of returned memory or
 * descriptors, thread context, side effects, error conventions.
 *
 * @param name Meaning, units, valid range, NULL-ability, ownership.
 * @return Meaning of every distinct return value.
 */
```

- Write a `@param` for each named parameter, in declaration order, using the exact name.
- Write `@return` for every non-void function, and never on a void function.
- Describe what the code actually does. Placeholder text such as "Object referenced by x" is rejected.

Check completeness locally:

```sh
python3 scripts/check-c-docs.py            # all tracked first-party sources
python3 scripts/check-c-docs.py FILE...    # selected files
```
