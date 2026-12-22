"""Formatting-independent Rust source contract checks.

Production validation is cargo check/test/clippy/fmt; these source-contract
checks only verify markers. Rustfmt may change arbitrary whitespace between
Rust tokens, so marker checks compare lexer-like token sequences instead of
binding security assertions to one particular code layout. String literals
retain their exact contents; identifier token boundaries remain significant.
"""
from __future__ import annotations
from pathlib import Path
import re
from functools import lru_cache

# Match Rust-ish tokens, preserving string and character literal content. This
# intentionally is not a compiler/parser; executable Cargo tests remain required.
_TOKEN = re.compile(r"""
    (?P<comment> //[\x00-\x09\x0b-\x0c\x0e-\uffff]* | /\*[\s\S]*?\*/ )
  | (?P<raw>(?:br|r)(?P<hashes>\#*)"[\s\S]*?"(?P=hashes))
  | (?P<string>(?:b|c)?"(?:\\.|[^"\\])*" )
  | (?P<char>b?'(?:\\.|[^'\\])')
  | (?P<ident>[A-Za-z_][A-Za-z_0-9]*)
  | (?P<number>[0-9]+(?:[A-Za-z_0-9.]*)?)
  | (?P<other>\S)
""", re.VERBOSE)

@lru_cache(maxsize=2048)
def _tokens(value: str) -> tuple[str, ...]:
    """Ignore lexical whitespace and optional trailing list/struct commas."""
    found = [m.group(0) for m in _TOKEN.finditer(value)
             if m.lastgroup != 'comment']
    return tuple(part for i, part in enumerate(found)
                 if not (part == ',' and i+1 < len(found)
                         and found[i+1] in (')', '}', ']')))

def _token_positions(value: str) -> list[tuple[str, int]]:
    matches = [m for m in _TOKEN.finditer(value) if m.lastgroup != 'comment']
    return [(m.group(0), m.start()) for i, m in enumerate(matches)
            if not (m.group(0) == ',' and i+1 < len(matches)
                    and matches[i+1].group(0) in (')', '}', ']'))]

class RustSource(str):
    """Rust text permitting whitespace-independent source-marker assertions.

    A string literal's contents remain unchanged. Exact substring matches work
    as before, including for comments; token fallback ignores spacing and
    optional rustfmt-inserted trailing commas. This is not a compiler parser.
    """
    def find(self, pattern: str, start: int = 0, end: int | None = None) -> int:
        if end is None:
            end = len(self)
        exact = super().find(pattern, start, end)
        if exact >= 0 or not isinstance(pattern, str) or not pattern:
            return exact
        if "://" in pattern:
            return -1  # A URL is a literal. Do not tokenize its suffix as a comment.
        wanted = _tokens(pattern)
        if not wanted:
            return -1
        entries = _token_positions(str(self)[start:end])
        tokens = tuple(tok for tok, _ in entries)
        n = len(wanted)
        for index in range(len(tokens)-n+1):
            if tokens[index:index+n] == wanted:
                return start + entries[index][1]
        return -1

    def index(self, pattern: str, start: int = 0, end: int | None = None) -> int:
        found = self.find(pattern, start, end)
        if found < 0:
            raise ValueError('substring not found')
        return found

    def __contains__(self, pattern: object) -> bool:
        return isinstance(pattern, str) and self.find(pattern) >= 0

    def __getitem__(self, key):
        value = super().__getitem__(key)
        return RustSource(value) if isinstance(key, slice) else value

    def split(self, sep=None, maxsplit=-1):
        return [RustSource(part) for part in super().split(sep, maxsplit)]

    def rsplit(self, sep=None, maxsplit=-1):
        return [RustSource(part) for part in super().rsplit(sep, maxsplit)]

def read_contract_text(path: str | Path, encoding: str = 'utf-8') -> str:
    file = Path(path)
    content = file.read_text(encoding=encoding)
    return RustSource(content) if file.suffix.lower() == '.rs' else content
