---
name: vercel-health-check
description: >-
  Checks production or preview deploy health (Vercel or other live URLs): HTTP
  status, primary user flows, and obvious runtime failures. Use when a [Health]
  issue cites deploy failures, HTTP 5xx/4xx on live URLs, broken core paths, or
  functional success-criteria gaps.
---

# Deploy Health Check

Discover URL from issue → README → vercel.json (do not guess hosts). Probe with `bash scripts/probe-url.sh <url>`.
