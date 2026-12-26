# SabootGate

Preflight receipt gate for AI agent binary-analysis sessions, by [TechAura](https://techaurah.com).

Saboot means evidence in Urdu and Hindi. Decompilers built for AI agents can turn a whole binary into readable C in seconds, and an agent can then read strings, callers and diffs through MCP tools. That speed makes one set of questions easy to skip: are we allowed to analyse this binary, which exact bytes did we analyse, what secrets might the agent see in the strings, and when does our decompiled copy get deleted?

SabootGate reads one small JSON manifest describing a planned analysis session and reports the missing receipts before any agent touches the binary. Standard library only, read-only, no network calls. It never opens, runs or decompiles the binary itself.

## What it checks

- Authorization basis: `own_binary`, `owner_permission`, `open_source_licence`, `bug_bounty_scope`, `client_contract` and similar count. A public download alone does not, and SabootGate says so.
- Provenance: a valid `binary_sha256`, the `binary_source`, and a stated `scope` so the agent does not wander the whole binary.
- Safety defaults: `execute_binary` planned outside a sandbox decision, open `network_egress` with no allowlist, and missing `secret_redaction` before strings reach an agent or a log.
- Custody: `retention_days` for the analysis store, encryption at rest, and a licence check before sharing decompiled output, which can be a derivative work.
- Reproducibility: the analyser `tool_version`, whether its release was signature or checksum verified, and a named session `owner`.

Every report ends with a plain Roman Urdu summary, so a small business owner can read the verdict without developer English.

## Quick start

```bash
python sabootgate.py examples/good-session.json
python sabootgate.py examples/risky-session.json --fail-on high
python sabootgate.py path/to/session.json --json
```

Exit code is 1 when `--fail-on` is set and a finding at or above that severity exists, so it can gate a CI job or an agent wrapper before a decompiler starts. Exit code 2 means the manifest could not be read.

The example in `examples/risky-session.json` is intentionally incomplete: it treats a public download as permission, plans to execute the binary, allows open network egress, keeps the store for a year, and shares output with no licence check. Auditing it should report all of that. The good example passes the high gate, and CI proves both on Ubuntu and Windows.

## Honest limits

SabootGate checks the receipts you wrote down, not the truth behind them. It cannot verify that permission was really granted, that the hash matches the file on disk, or that redaction actually catches every secret. Treat a clean report as "the paperwork is complete", then still verify the permission and the hash against the real binary. It is a preflight gate, not legal advice.

## Why this exists

Built after studying trending agent tooling, including [sai2fast/zword](https://github.com/sai2fast/zword) (Apache-2.0), a reverse engineering engine built for AI agents that decompiles whole binaries to typed C and exposes the results over MCP. The engine answers what a binary does, backed by the original bytes. The gap SabootGate fills sits one step earlier: a small, checkable receipt that the session was authorized, scoped, redacted and time-limited, whichever decompiler or agent runs next. Original TechAura code, no copied implementation.

## Development

```bash
python -m unittest -v
python sabootgate.py examples/good-session.json --fail-on high
```

MIT licence. Issues and small pull requests welcome; see CONTRIBUTING.md.
