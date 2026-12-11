---
name: update-readme-docs
description: >-
  Restructures or completes a project README to the Repo Health documentation
  UX order: summary, screenshots, architecture diagram, sequence diagrams,
  remaining capabilities. Use when a [Health] issue cites documentation UX,
  missing screenshots, missing diagrams, or wall-of-text READMEs.
---

# Update README Docs

Enforce with `python3 scripts/check-readme-ux.py README.md` (`pack/criteria.json`). Placeholders OK if screenshots cannot be captured; do not fake images.
