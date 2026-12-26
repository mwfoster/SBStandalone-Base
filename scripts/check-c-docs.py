#!/usr/bin/env python3
"""Check that every first-party C/C++ function definition is documented.

The sources are formatted with the repository .clang-format (Linux kernel
style), so a function body opens with a "{" alone on a line in column 0.
Every such definition must be preceded directly by a Doxygen block:

    /**
     * @brief What the function does.
     *
     * @param name Meaning of every parameter, in order.
     * @return What is returned (omitted for void functions).
     */

Usage: check-c-docs.py [FILE...]   (default: all tracked first-party sources)
Exits non-zero and lists every violation when documentation is missing,
incomplete, names parameters that do not exist, or uses placeholder text.
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_SUFFIXES = (".c", ".h", ".inc", ".cpp")
EXCLUDED_PARTS = ("third_party",)
# Placeholder phrases produced by earlier generated comments; they describe
# nothing and must be replaced by real documentation.
PLACEHOLDERS = (
    "Object referenced by",
    "Flag controlling whether",
    "Size or count for",
    "Input text for",
    "Mutable text buffer for",
    "Capacity or item count associated",
    "Destination buffer for the result",
    "Value for ",
)
IDENT = re.compile(r"[A-Za-z_]\w*")


def tracked_sources():
    out = subprocess.run(["git", "ls-files"], cwd=ROOT, check=True,
                         capture_output=True, text=True).stdout.split()
    return [ROOT / p for p in out
            if p.endswith(SOURCE_SUFFIXES)
            and not any(part in p.split("/") for part in EXCLUDED_PARTS)]


def matching_paren(text, start):
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    return -1


def split_params(text):
    params, depth, current = [], 0, ""
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            params.append(current.strip())
            current = ""
        else:
            current += ch
    if current.strip():
        params.append(current.strip())
    return params


def param_name(param):
    """Return the declared name of one parameter, or None if unnamed."""
    param = re.sub(r"/\*.*?\*/", "", param).strip()
    if param in ("void", "...", ""):
        return None
    pointer = re.search(r"\(\s*\*\s*(\w+)\s*\)", param)  # function pointer
    if pointer:
        return pointer.group(1)
    param = re.sub(r"\[.*?\]", "", param)  # array suffixes
    words = IDENT.findall(param)
    if len(words) < 2:
        return None  # type only, e.g. "struct x *"
    return words[-1]


def signature_start(lines, brace):
    """Index of the first line of the signature ending just above brace."""
    i = brace - 1
    while i > 0:
        prev = lines[i - 1].rstrip()
        if (not prev or prev.endswith((";", "}", "*/", "{"))
                or prev.lstrip().startswith(("#", "//"))):
            break
        i -= 1
    return i


def check_file(path):
    problems = []
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    for number, line in enumerate(lines):
        if line.rstrip() != "{":
            continue
        start = signature_start(lines, number)
        signature = " ".join(l.strip() for l in lines[start:number])
        open_paren = signature.find("(")
        if open_paren < 0 or signature.startswith(("struct ", "enum ", "union ", "typedef ")) and "(" not in signature:
            continue
        head = signature[:open_paren].strip()
        names = IDENT.findall(head)
        if not names or names[-1] in ("if", "for", "while", "switch", "return", "sizeof"):
            continue
        name = names[-1]
        close = matching_paren(signature, open_paren)
        if close < 0:
            continue
        params = [p for p in (param_name(p) for p in split_params(signature[open_paren + 1:close])) if p]
        returns = re.sub(r"\b(static|inline|extern|__inline__|const|operator|__init|__exit)\b", "", head[: head.rfind(name)]).strip()
        is_void = returns == "void"
        where = f"{path.relative_to(ROOT).as_posix()}:{start + 1}: {name}()"

        end = start - 1
        if end < 0 or not lines[end].strip().endswith("*/"):
            problems.append(f"{where}: missing /** ... */ documentation block")
            continue
        begin = end
        while begin > 0 and "/*" not in lines[begin]:
            begin -= 1
        block = "\n".join(lines[begin:end + 1])
        if not lines[begin].lstrip().startswith("/**"):
            problems.append(f"{where}: documentation must start with /**")
            continue
        if "@brief" not in block:
            problems.append(f"{where}: missing @brief")
        documented = re.findall(r"@param(?:\[[^\]]*\])?\s+(\w+)", block)
        for p in params:
            if p not in documented:
                problems.append(f"{where}: missing @param {p}")
        for p in documented:
            if p not in params:
                problems.append(f"{where}: @param {p} does not name a parameter")
        has_return = re.search(r"@returns?\b|@retval\b", block)
        if not is_void and not has_return:
            problems.append(f"{where}: missing @return")
        if is_void and has_return:
            problems.append(f"{where}: @return on a void function")
        for phrase in PLACEHOLDERS:
            if phrase in block:
                problems.append(f"{where}: placeholder text '{phrase}'")
    return problems


def main(argv):
    files = [Path(a).resolve() for a in argv] if argv else tracked_sources()
    problems = []
    for path in files:
        problems.extend(check_file(path))
    for problem in problems:
        print(problem)
    print(f"{len(problems)} documentation problem(s) in {len(files)} file(s)",
          file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
