r"""Inspect ordinary Rust string literal backslash escapes across crates/.

This is a source-level regression guard, NOT a Rust compiler or borrow checker.
Raw string literals, chars, line comments, and nested block comments are skipped.
"""
from __future__ import annotations

import argparse
from pathlib import Path


def _ident(char: str) -> bool:
    return char.isalnum() or char == "_"


def check_source(source: str, path: str = "<memory>") -> list[str]:
    failures: list[str] = []
    length = len(source)
    i = 0
    while i < length:
        if source.startswith("//", i):
            end = source.find("\n", i + 2)
            i = length if end == -1 else end + 1
            continue
        if source.startswith("/*", i):
            depth = 1
            i += 2
            while i < length and depth:
                if source.startswith("/*", i):
                    depth += 1
                    i += 2
                elif source.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
            if depth:
                failures.append(f"{path}: unterminated block comment")
            continue

        # Rust raw string literals: r"...", r#"..."#, br#"..."# etc.
        raw_start = None
        if i == 0 or not _ident(source[i - 1]):
            for prefix in ("br", "cr", "r"):
                if source.startswith(prefix, i):
                    h = i + len(prefix)
                    while h < length and source[h] == "#":
                        h += 1
                    if h < length and source[h] == '"':
                        raw_start = (h + 1, '"' + "#" * (h - i - len(prefix)))
                        break
        if raw_start:
            beginning, ending = raw_start
            end = source.find(ending, beginning)
            if end == -1:
                failures.append(f"{path}:{source.count(chr(10), 0, i) + 1}: unterminated raw string")
                break
            i = end + len(ending)
            continue

        # Skip single-character Rust literals without confusing lifetimes.
        if source[i] == "'":
            end = i + 1
            if end < length and source[end] == "\\":
                end += 1
                if end < length and source[end] == "u" and end + 1 < length and source[end + 1] == "{":
                    close = source.find("}", end + 2, end + 12)
                    end = close + 1 if close >= 0 else end + 2
                elif end < length and source[end] == "x":
                    end += 3
                else:
                    end += 1
            elif end < length:
                end += 1
            if end < length and source[end] == "'":
                i = end + 1
                continue

        # Quotes inside skipped comments/raw strings/chars will not be parsed.
        if source[i] != '"':
            i += 1
            continue
        string_line = source.count("\n", 0, i) + 1
        i += 1
        terminated = False
        while i < length:
            ch = source[i]
            if ch == '"':
                i += 1
                terminated = True
                break
            if ch != "\\":
                i += 1
                continue
            pos = i
            if i + 1 >= length:
                failures.append(f"{path}:{source.count(chr(10), 0, pos) + 1}: dangling string escape")
                i = length
                break
            next_char = source[i + 1]
            if next_char in ("0", "\\", '"', "'", "n", "r", "t"):
                i += 2
            elif next_char == "x":
                digits = source[i + 2:i + 4]
                if len(digits) != 2 or any(c not in "0123456789abcdefABCDEF" for c in digits):
                    failures.append(f"{path}:{source.count(chr(10), 0, pos) + 1}: invalid hex string escape")
                i += 4
            elif next_char == "u":
                if i + 2 >= length or source[i + 2] != "{":
                    failures.append(f"{path}:{source.count(chr(10), 0, pos) + 1}: invalid unicode string escape")
                    i += 2
                else:
                    close = source.find("}", i + 3, i + 14)
                    digits = source[i + 3:close].replace("_", "") if close != -1 else ""
                    if not (1 <= len(digits) <= 6) or any(c not in "0123456789abcdefABCDEF" for c in digits):
                        failures.append(f"{path}:{source.count(chr(10), 0, pos) + 1}: invalid unicode digits")
                    i = close + 1 if close != -1 else i + 3
            elif next_char == "\n":
                i += 2
                while i < length and source[i] in (" ", "\t", "\r", "\n"):
                    i += 1
            else:
                failures.append(f"{path}:{source.count(chr(10), 0, pos) + 1}: unknown escape \\{next_char} (use raw string for Windows paths)")
                i += 2
        if not terminated:
            failures.append(f"{path}:{string_line}: unterminated ordinary string")
            break
    return failures


def scan_workspace(root: Path) -> list[str]:
    problems = []
    for path in sorted((root / "crates").rglob("*.rs")):
        problems.extend(check_source(path.read_text(encoding="utf-8"), str(path.relative_to(root))))
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description="Rust string escape source preflight, NOT a Rust compiler")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    problems = scan_workspace(args.root)
    if problems:
        print("FAIL: Rust literal string escape scan")
        for line in problems:
            print(line)
        return 1
    print("PASS: Rust ordinary/raw string escape scan across crates (Rust compilation still required).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
