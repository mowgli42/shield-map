---
name: tune-agents-md
description: >-
  Create or tighten a repo-specific root AGENTS.md using ossrules.md patterns.
  Use when a [Health] issue cites a missing or generic AGENTS.md, when the
  nightly Agent Overlay role runs, or when the user asks to tune agent rules
  for this repository.
---

# Tune AGENTS.md

Fill `templates/agents.md` with this repo’s commands only. Enforce: `python3 scripts/check-agents-md.py AGENTS.md`.
