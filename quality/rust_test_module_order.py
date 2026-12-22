"""Advisory source preflight for Clippy's `items_after_test_module` lint.

Clippy/Cargo remain authoritative. This scanner deliberately checks only
file-scope `#[cfg(test)] mod ...` blocks, including a few legitimate
intermediate Rust attributes, and rejects following non-test source items. Consecutive test-only modules
are allowed at the end of a source file.
It never changes Rust source and uses only Python's standard library.
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path

TEST_MODULE = re.compile(
    r'(?m)^#\[cfg\s*\(\s*test\s*\)\s*\][ \t]*\r?\n'
    r'(?:#\[[^\r\n]*\][ \t]*\r?\n)*'
    r'mod[ \t]+(?P<name>[A-Za-z_][A-Za-z_0-9]*)[ \t]*\{'
)
RAW = re.compile(r'(?:br|r)(?P<hash>#{0,255})"')
CHAR = re.compile(r"'(?:\\.|[^'\\\r\n])'")


def skip_comment_or_literal(src: str, i: int) -> int | None:
    """Skip strings/comments so braces inside them do not affect matching."""
    if src.startswith('//', i):
        end = src.find('\n', i + 2)
        return len(src) if end < 0 else end
    if src.startswith('/*', i):
        depth, j = 1, i + 2
        while j < len(src) and depth:
            if src.startswith('/*', j):
                depth += 1
                j += 2
            elif src.startswith('*/', j):
                depth -= 1
                j += 2
            else:
                j += 1
        if depth:
            raise ValueError('unterminated Rust block comment')
        return j
    raw = RAW.match(src, i)
    if raw and (i == 0 or not (src[i-1].isalnum() or src[i-1] == '_')):
        sentinel = '"' + raw.group('hash')
        end = src.find(sentinel, raw.end())
        if end < 0:
            raise ValueError('unterminated Rust raw string')
        return end + len(sentinel)
    if src[i] == '"' or (src[i] in 'bc' and i + 1 < len(src) and src[i + 1] == '"'):
        j = i + (2 if src[i] != '"' else 1)
        while j < len(src):
            if src[j] == '\\':
                j += 2
            elif src[j] == '"':
                return j + 1
            else:
                j += 1
        raise ValueError('unterminated Rust string')
    if src[i] == "'":
        char = CHAR.match(src, i)
        if char:
            return char.end()
    return None


def closing_brace(src: str, opening: int) -> int:
    """Find a Rust block's matching closing brace, ignoring lexical literals."""
    if src[opening] != '{':
        raise ValueError('expected opening brace')
    depth, i = 0, opening
    while i < len(src):
        skip = skip_comment_or_literal(src, i)
        if skip is not None:
            i = skip
            continue
        if src[i] == '{':
            depth += 1
        elif src[i] == '}':
            depth -= 1
            if depth == 0:
                return i
            if depth < 0:
                raise ValueError('unbalanced braces')
        i += 1
    raise ValueError('unterminated Rust module')


def first_noncomment(src: str, start: int) -> int | None:
    i = start
    while i < len(src):
        if src[i].isspace():
            i += 1
            continue
        skip = skip_comment_or_literal(src, i)
        if skip is None or not (src.startswith('//', i) or src.startswith('/*', i)):
            return i
        i = skip
    return None


def violations_in_source(src: str) -> list[tuple[int, str, int]]:
    # A source file can end with *several* distinct #[cfg(test)] modules.
    # Treat those as one contiguous tail; still reject any production item
    # following a test module, even if it has an attribute of its own.
    errors = []
    matches = list(TEST_MODULE.finditer(src))
    for i, match in enumerate(matches):
        brace = src.find('{', match.start(), match.end())
        closed = closing_brace(src, brace)
        after = first_noncomment(src, closed + 1)
        if after is None:
            continue
        next_test_start = matches[i + 1].start() if i + 1 < len(matches) else None
        if after == next_test_start:
            continue
        errors.append((src.count('\n', 0, match.start()) + 1,
                       match.group('name'),
                       src.count('\n', 0, after) + 1))
    return errors


def scan_project(root: Path) -> list[str]:
    if not (root / 'Cargo.toml').is_file() or not (root / 'crates').is_dir():
        return ['Not an AEGIS Cargo workspace (Cargo.toml and crates/ required)']
    sources = sorted((root / 'crates').rglob('*.rs'))
    if not sources:
        return ['No Rust sources found under crates/']
    errors = []
    for src in sources:
        try:
            text = src.read_text(encoding='utf-8')
            for line, name, following in violations_in_source(text):
                errors.append(
                    f'{src.relative_to(root)}:{line}: '
                    f'test module {name} precedes another item at line {following}; '
                    'move the test module after all regular items'
                )
        except (UnicodeError, ValueError) as exc:
            errors.append(f'{src.relative_to(root)}: unable to check module order: {exc}')
    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    args = ap.parse_args()
    root = args.root.resolve()
    errors = scan_project(root)
    if errors:
        for error in errors:
            print('FAIL:', error)
        return 1
    print('PASS: no items follow file-scope #[cfg(test)] modules in Rust crates (advisory).')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
