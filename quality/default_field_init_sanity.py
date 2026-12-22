"""Conservative source-level guard for adjacent default-field reassignment.

Clippy is authoritative. This check only catches the specific direct pattern that
regressed M24 HostProfile's all-targets tests. It intentionally does not flag
Drop-bearing types, which cannot always use struct-update syntax safely.
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path

# Adjacent statements, allowing whitespace and comments, but not arbitrary
# intervening expressions. This is intentionally narrower than Rust parsing.
_ADJACENT = re.compile(
    r"(?m)^[ \t]*let\s+mut\s+(?P<var>[A-Za-z_]\w*)\s*=\s*"
    r"(?P<ty>[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*)::default\(\);"
    r"[ \t]*(?:(?:\r?\n)[ \t]*(?://[^\r\n]*)?)*"
    r"(?P=var)\.(?P<field>[A-Za-z_]\w*)\s*=\s*"
)


def check_source(source: str, path: str = "<memory>") -> list[str]:
    problems = []
    for match in _ADJACENT.finditer(source):
        name = match.group("ty").split("::")[-1]
        # Clippy's suggested `Type { field: value, ..Default::default() }`
        # cannot be applied mechanically to Drop-bearing structs. Do not
        # rewrite their initialization without a borrow/ownership review.
        if re.search(r"\bimpl\s+Drop\s+for\s+" + re.escape(name) + r"\b", source):
            continue
        lineno = source.count("\n", 0, match.start()) + 1
        problems.append(
            f"{path}:{lineno}: possible clippy::field_reassign_with_default "
            f"in {name}.{match.group('field')}; initialize the field in the struct literal"
        )
    return problems


def scan_workspace(root: Path) -> list[str]:
    problems = []
    for path in sorted((root / "crates").rglob("*.rs")):
        problems.extend(check_source(path.read_text(encoding="utf-8"), str(path.relative_to(root))))
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description="Limited Rust Default-field Clippy source preflight")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    issues = scan_workspace(args.root)
    if issues:
        print("FAIL: direct default-field reassignments likely rejected by strict Clippy:")
        for problem in issues:
            print(" - " + problem)
        return 1
    print("PASS: no adjacent non-Drop Default field reassignments in Rust crate sources")
    print("NOTE: This is a narrow source heuristic, not a substitute for cargo clippy --all-targets -D warnings.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
