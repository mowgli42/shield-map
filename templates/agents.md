# AGENTS.md template (fill per repo — never commit this file as-is)

Copy into the target repo root as `AGENTS.md`. Replace every angle-bracket and drop sections that do not apply. Target length: 40–120 lines. First rule: stay concise.

Do not paste ponytail, OpenSpec, or the health skill pack into this file. Point at them.

```markdown
# <repo-name>

<One sentence: what this repo does today.>
Stack: <actual languages / frameworks / data store>.
Posture: graham-bell if the repo is <30 days old, otherwise ponytail.
Shared health pack lives in `.cursor/skills/` and `.cursor/rules/` — follow those for [Health] work.

## Commands

- Dev: `<exact command>`
- Test (one file): `<exact command>`
- Lint / typecheck: `<exact command>`
- Demo: `<exact command or Vercel URL>`
- Secrets: `bash scripts/scan-secrets.sh .`

## Hard prohibitions

- Do not commit private keys, `*-key.pem`, `*.key`, `.env` secrets, or `BEGIN … PRIVATE KEY` blobs. Generate credentials locally; gitignore them. Public certs may stay.
- Do not <specific dangerous action in this repo>. Do this instead: <specific alternative>.
- Do not invent commands, env vars, or routes that are not in this tree.
- Do not rewrite OpenSpec / Gherkin / Beads to match a hoped-for future. Update them only when code already changed.

## Verify by change type

| Change | Check |
| --- | --- |
| UI / Svelte | <dev command + which screen> |
| API / FastAPI | <test or curl of the touched route> |
| Spec | matching `.feature` + OpenSpec capability still true |
| Deploy | live URL HTTP 200 and the primary flow named in README |
| Secrets / TLS | `bash scripts/scan-secrets.sh .` passes |

## Source of truth

- Behavior: OpenSpec + `features/*.feature`
- Remaining work: Beads / GitHub issues
- Demo evidence: DEMO.md / screenshots / sample logs
- Health bar: do not duplicate `SUCCESS_CRITERIA.md` here

## House vocabulary

- <Term this repo uses> — <meaning>. Do not write <near-synonym this repo rejects>.

## Good / bad (only if taken from this repo)

Bad: `<real anti-pattern path or snippet>`
Good: `<real preferred path or snippet>`

## Borrowed patterns

- <pattern name> from <owner/repo> via ossrules.md — why it fits here
```
