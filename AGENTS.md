# AGENTS.md — Unwire

Guidance for any AI agent or contributor working in this repo.
Keep this file under 200 lines. Detail lives in `README.md` and
`SKILL.md` — read them before changing extraction or the viewer.

## What Unwire is

A skill + tool that understands any project A–Z: where code starts, where
it ends, and how everything is wired — as a graphical, explained map.
It statically extracts a deterministic contract graph from a polyglot
codebase (Rust, TypeScript/React/Electron, Python, Go, Java/Spring,
Angular) plus its infrastructure (Terraform/OpenTofu, Ansible,
Kubernetes/Helm, CloudFormation, Pulumi, CDK) into one graph:
entrypoints, IPC/JSON-RPC/HTTP contracts, database access, process
spawns, env vars (names only), Docker services, event topics.
Python 3 standard library only. No installs, no network, local-only.

## Repo map

- `SKILL.md` — the skill contract: when to use, workflow, hard rules.
- `scripts/unwire.py` — extractor + viewer generator (the core).
- `scripts/verify.py` — graph verification (schema, dangling edges).
- `scripts/explain.py` — bounded, cited evidence-pack explanations
  (offline extractive, or optional local LLM backends).
- `scripts/mcp_server.py` — MCP stdio server over a generated graph.
- `tests/test_unwire.py` + `tests/fixtures/` — unittest suite and the
  sample polyglot fixture project.

## Build and test

```bash
python3 -m unittest discover -s tests -v
python3 scripts/unwire.py /path/to/project --out /tmp/unwire-out
python3 scripts/verify.py /tmp/unwire-out/graph.json
# open /tmp/unwire-out/index.html in a browser
```

Outputs: `index.html` (standalone viewer, no CDN), `graph.json`
(schema v2), `REPORT.md`, sharded index + `contract-index.json`.

## Non-negotiable rules

1. **Deterministic contract graph is the truth.** Same input, same
   graph. Tree-sitter/LSP/SCIP are optional precision enrichment only;
   an LLM only explains a bounded, cited evidence pack — it never
   invents edges, handlers, or flows.
2. **Every edge carries `file:line` evidence**, confidence, and
   resolution status. Unmatched/dynamic contracts become explicit
   `contract_unresolved` nodes. Edges are never invented, and there
   are no dangling edges — `verify.py` must pass on every graph.
3. **Static text analysis only.** The target project is never run,
   built, imported, or installed. If its tree is dirty or owned by
   another task, graph a separate clone/snapshot and record the SHA.
4. **Stdlib-only Python core.** No pip installs, no network calls, no
   CDN in the viewer (CSP `default-src 'none'`). Anything optional
   (LLM backends) is localhost-only by default; a remote endpoint is
   refused unless explicitly allowed.
5. **Secrets names-only.** Env vars and secret references are recorded
   by name, never by value. Redaction is on by default; secret
   literals are scrubbed before serialization. Graph outputs are
   sensitive architecture artifacts — never publish them automatically.
6. **Honest ends.** END is claimed only for a proven end; otherwise
   DEPENDENCY LEAF / DATA LEAF / UNRESOLVED with the termination
   reason. Imports never masquerade as execution; candidate or
   unresolved connections are labelled UNKNOWN / not proven.

## Viewer rules

- **Storyboard is the default view** and the graph UI must show visible
  arrows and flow a human can follow: one typed journey at a time from
  a START node (Execution | Dependency | Data | Unresolved), each type
  following only its own relations.
- System Map (group cards, aggregated arrows, drill-in) and Explore
  Graph (dense graph, layouts, search, filters) stay in the same
  standalone HTML file.
- Clicking any node/card opens "How this flow works":
  `upstream → THIS NODE → downstream` with plain-English numbered
  steps generated from real edges only, evidence per step.
- A viewer change is verified by opening the generated `index.html`
  and looking at it — arrows visible, flow followable, no blank or
  overlapping mess. A passing unit test alone is not UI verification.

## Workflow

- Plan first for anything non-trivial: tree untouched while planning,
  plan outside the repo, "verified" vs "to verify" separated.
- Parent verifies before anything is pushed. Small logical commits.
- Finish what is running before starting something new; one issue at a
  time. Report progress while long work runs — silence reads as stuck.
- Before closing work, write a step-by-step replication guide in simple
  language so the owner can redo it alone.
- New language/IaC extractors land with fixture coverage in
  `tests/fixtures/` and assertions on starts, edges, and evidence —
  counts alone do not prove an extractor.
- Spot-check sample edges at their evidence `file:line` before
  presenting any graph as correct.

## Deterministic hooks

Rules that must never break are enforced by `scripts/hooks/check.py`
(stdlib only, no network), not left to prose:

- `--staged` — blocks staged credential material (private keys, tokens,
  hardcoded password/secret assignments) and forbidden files
  (`.env`, `*.pass`, `*.pem`, `*.key`).
- `--docker-copy` — every production `include_str!`/`include_bytes!`
  file must be in the COPY set of every Dockerfile that copies its
  source tree; every COPY source must exist.
- `--agents` — this file stays ≤200 lines; `CLAUDE.md` imports it.
- `--pretooluse` — Claude Code hook (`.claude/settings.json`): blocks
  commands that echo credentials or write `credential.helper` into
  `.git/config`; after edits it re-runs the COPY/AGENTS checks.

Install the git hook once per clone:
`git config core.hooksPath scripts/hooks`. Run manually any time:
`python3 scripts/hooks/check.py --all`.

## Gotchas

- Extraction is regex/text-based by design: dynamic dispatch, reflection,
  and generated code will be unresolved — label them, do not guess.
- Keep `SKILL.md`, `README.md`, and CLI `--help` in sync when flags or
  outputs change; the skill text is part of the product.
- Schema changes to `graph.json` bump the schema version and update
  `verify.py`, the viewer, and `explain.py`/`mcp_server.py` together.
- Do not commit generated graph outputs (`index.html`, `graph.json`,
  caches) from real projects into this repo.
