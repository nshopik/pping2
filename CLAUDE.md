# Project guidance for Claude Code

Maintained fork of `pollere/pping`. The implementation is a single translation
unit (`pping.cpp`).

## GitHub remotes and PR targets

- `origin` = `nshopik/pping2` (the fork — push here, open PRs here)
- `upstream` = `pollere/pping` (read-only)

`gh pr create` defaults to targeting the upstream when run inside a fork
checkout, which is wrong here. Always pass the fork explicitly:

```
gh pr create --repo nshopik/pping2 --base master --head <branch> ...
```

Target `pollere/pping` only when explicitly contributing back upstream — ask
first.

## Golden files

Regenerate `test/golden/` with `make goldens` (after `make pcaps` if
`test/synth/` changed). Changing output format means regenerating goldens for
every mode.

## Local-only artifacts (do not commit)

`docs/superpowers/` is deprecated: add nothing there. `.gitignore` blocks it;
never `git add -f` inside it. Specs go in `docs/specs/` per
`docs/CONVENTIONS.md` and are committed. Plans, brainstorm notes and any other
planning artifact produced during a task stay on disk, uncommitted. `make bench`
output goes in an issue body, never in a repo file.

## TODOS.md hygiene

A completed TODO gets its line **removed entirely** — not `- [x] ...`, not
moved to a "Completed" section. `TODOS.md` only lists work still open.

## Doc conventions

Decision records, specs, ROADMAP: `docs/CONVENTIONS.md`. Read the records touching your area first.

## Doc rules

- Detail the code doesn't show goes in the commit, spec or a topic doc (such
  as `clickhouse.md`), never in module docs.
- A fact the code and paths don't show has one reference doc, updated in the
  MR that changes it.
- A CHANGELOG entry is one plain sentence on a notable change, with no
  rationale.
- A CHANGELOG entry has no bold except a `**Breaking:**` or
  `**Upgrade note:**` prefix.

## Review invariants

Reviewers cite these rules: goldens regenerated for every mode when output
format changes; `TODOS.md` lists only open work; nothing under
`docs/superpowers/` is committed. Reference sources: `test/golden/` (expected
output per mode), `clickhouse.md` (ClickHouse schema and loader) and
`docs/specs/`.
