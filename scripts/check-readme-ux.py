#!/usr/bin/env python3
"""Enforce SUCCESS_CRITERIA §3 / pack/criteria.json README UX section order."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_criteria() -> dict:
    return json.loads((ROOT / "pack" / "criteria.json").read_text(encoding="utf-8"))


def section_positions(text: str, patterns: dict[str, str]) -> dict[str, int | None]:
    positions: dict[str, int | None] = {}
    for key, pattern in patterns.items():
        match = None
        for i, line in enumerate(text.splitlines()):
            if re.match(pattern, line.strip()):
                match = i
                break
        positions[key] = match
    return positions


def check_readme(path: Path, criteria: dict) -> list[str]:
    errors: list[str] = []
    text = path.read_text(encoding="utf-8")
    order = criteria["readme_ux"]["required_section_order"]
    patterns = criteria["readme_ux"]["heading_patterns"]
    pos = section_positions(text, patterns)
    missing = [k for k in order if pos[k] is None]
    if missing:
        errors.append(f"{path}: missing sections: {', '.join(missing)}")
        return errors
    last = -1
    for key in order:
        cur = pos[key]
        assert cur is not None
        if cur < last:
            errors.append(
                f"{path}: section '{key}' at line {cur + 1} out of order "
                f"(previous ended near {last + 1})"
            )
        last = cur
    # Wall-of-text first: first H1/H2 after title should not be a deep internals dump
    # before summary. If summary exists but first content heading is "History"/"Migration"
    # before summary, flag it.
    lines = text.splitlines()
    early = "\n".join(lines[: min(40, len(lines))])
    if re.search(r"(?i)^##\s+(history|migration|internals|deep dive)\b", early, re.M):
        summary_at = pos["summary"]
        hist = None
        for i, line in enumerate(lines[:40]):
            if re.match(r"(?i)^##\s+(history|migration|internals|deep dive)\b", line):
                hist = i
                break
        if hist is not None and summary_at is not None and hist < summary_at:
            errors.append(f"{path}: wall-of-text/history appears before summary")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="README paths (default: ./README.md if present)",
    )
    args = parser.parse_args()
    criteria = load_criteria()
    paths = args.paths or ([ROOT / "README.md"] if (ROOT / "README.md").is_file() else [])
    if not paths:
        print("no README paths given", file=sys.stderr)
        return 2
    errors: list[str] = []
    for path in paths:
        if not path.is_file():
            errors.append(f"missing file: {path}")
            continue
        errors.extend(check_readme(path, criteria))
    if errors:
        print("check-readme-ux FAILED:")
        for e in errors:
            print(f"  - {e}")
        return 1
    print("check-readme-ux OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
