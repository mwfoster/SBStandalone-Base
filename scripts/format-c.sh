#!/bin/sh
# Format (default) or check (--check) all first-party C/C++ sources with the
# repository .clang-format. Third-party code is never touched.
# Requires clang-format 18 (the version CI uses).
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
mode=-i
if [ "${1:-}" = --check ]; then
	mode="--dry-run --Werror"
fi
git ls-files '*.c' '*.h' '*.inc' '*.cpp' | grep -v '/third_party/' |
	xargs clang-format $mode -style=file
