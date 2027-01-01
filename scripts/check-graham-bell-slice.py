#!/usr/bin/env python3
"""Check whether a prototype slice left graham-bell required artifacts."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def exists_any(repo: Path, patterns: list[str]) -> bool:
    for pat in patterns:
        if any(ch in pat for ch in "*?[]"):
            if list(repo.glob(pat)) or list(repo.glob(f"**/{pat}")):
                return True
        else:
            p = repo / pat
            if p.exists():
                return True
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path, nargs="?", default=Path("."))
    args = parser.parse_args()
    repo = args.repo.resolve()
    cfg = json.loads((ROOT / "pack" / "graham-bell-artifacts.json").read_text(encoding="utf-8"))
    markers = cfg["marker_files"]
    missing: list[str] = []
    checks = {
        "demo_command_doc": markers["demo_command_doc"],
        "screenshot_walkthrough": markers["screenshot_walkthrough"],
        "sample_logs": markers["sample_logs"],
        "openspec_plus_gherkin_validated_vs_aspirational": markers["openspec"]
        + markers["gherkin"],
    }
    for name, patterns in checks.items():
        if not exists_any(repo, patterns):
            missing.append(name)
    # beads roadmap: any of .beads, bd notes, ROADMAP.md, beads/
    if not exists_any(repo, [".beads", "beads/", "ROADMAP.md", "BEADS.md"]):
        missing.append("beads_production_roadmap")
    if missing:
        print("check-graham-bell-slice FAILED (missing):")
        for m in missing:
            print(f"  - {m}")
        return 1
    print("check-graham-bell-slice OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
