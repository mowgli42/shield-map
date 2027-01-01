#!/usr/bin/env python3
"""Enforce pack/criteria.json AGENTS.md constraints on one or more files."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_criteria() -> dict:
    return json.loads((ROOT / "pack" / "criteria.json").read_text(encoding="utf-8"))


def check(path: Path, criteria: dict) -> list[str]:
    errors: list[str] = []
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    cfg = criteria["agents_md"]
    if len(lines) > cfg["max_lines"]:
        errors.append(f"{path}: {len(lines)} lines > max {cfg['max_lines']}")
    for heading in cfg["required_headings"]:
        if not re.search(rf"^##\s+{re.escape(heading)}\s*$", text, re.M):
            errors.append(f"{path}: missing ## {heading}")
    for needle in cfg["forbidden_placeholders"]:
        if needle in text:
            errors.append(f"{path}: placeholder left in place: {needle!r}")
    # Generic smell: identical boilerplate that never names a local path/script
    if "scripts/" not in text and "./" not in text and "`npm" not in text and "`python" not in text and "`bash" not in text:
        errors.append(f"{path}: no local command paths detected (likely generic)")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", type=Path)
    args = parser.parse_args()
    criteria = load_criteria()
    errors: list[str] = []
    for path in args.paths:
        if not path.is_file():
            errors.append(f"missing: {path}")
            continue
        errors.extend(check(path, criteria))
    if errors:
        print("check-agents-md FAILED:")
        for e in errors:
            print(f"  - {e}")
        return 1
    print("check-agents-md OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
