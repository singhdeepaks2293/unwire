# Unwire — A–Z codebase graph skill (v2)

## When to use
User wants to understand a project end-to-end: where code starts, where it
ends, how everything connects (especially polyglot: Rust / TypeScript /
React / Electron / Python / Go / Java / Angular, plus IaC), as a graphical,
explained map — or asks "unwire this project", "how is this wired",
"trace X from A to Z", "what breaks if I change Y".

Three-reviewer agreed design (2026-12-14, 3/3 AGREE WITH CHANGES):
deterministic contract graph is the foundation; tree-sitter/LSP/SCIP are
optional precision enrichment only; LLM never invents graph edges.

## Workflow
1. Identify the project root. NEVER run/build/test the target project to
   graph it — extraction is static text analysis only. If the working tree
   is dirty or owned by another task, graph a separate clone/snapshot and
   record the exact commit SHA.
2. Run: `python3 scripts/unwire.py <project> --out <outdir> [--source-note "..."]`
   (Python stdlib only, no installs, no network, local-only.)
   Options: `--redaction redacted|full|summary-only` (default **redacted**,
   private-safe), `--functions [--max-depth N] [--max-fanout N]` (opt-in
   bounded function call graph, hidden in HTML by default),
   `--runtime overlay.jsonl` (runtime evidence, explicit contract ids only),
   `--cache-dir DIR` / `--no-cache` (incremental index; default
   `<out>/.unwire-cache`), `--tree-sitter auto|off`.
3. Verify: `python3 scripts/verify.py <outdir>/graph.json` and spot-check
   sample edges at their evidence file:line before presenting.
4. Present: REPORT.md summary (stack, starts, ends, counts, unresolved
   contracts, gaps), link index.html + graph.json, trace at least one
   A–Z flow with its file:line chain.
5. Query (optional MCP): `python3 scripts/mcp_server.py <outdir>` — stdio
   JSON-RPC tools `search`, `node`, `neighbors`, `trace`, `unresolved`,
   `explain_pack` (bounded cited evidence pack + hard-rules prompt, so any
   connected LLM explains only from evidence, citing [E#]).
6. Explain (optional LLM adapter): `python3 scripts/explain.py <outdir>
   "how does auth.login flow" [--node NAME] [--backend ...] [--dry-run]
   [--json]`. Deterministic retrieval builds a bounded evidence pack
   (default ≤24 nodes / ≤40 edges, each fact cited [E#] with relation,
   evidence file:line, confidence, resolution; file nodes are leaves so
   unrelated file-level edges don't pollute a contract's pack; unresolved/
   candidate facts capped). The LLM never sees the whole graph or secrets
   (redacted graph, env names only) and the prompt hard-rules forbid
   inventing edges/handlers, require [E#] on every claim, unresolved =
   UNKNOWN, candidate ≠ proven, dependency ≠ execution. Backends:
   `extractive` (default, no LLM, offline template explanation, every
   statement cited), `ollama` (POST 127.0.0.1:11434/api/chat, default
   model `qwen3:4b`), `openai-compat` (POST /v1/chat/completions for
   llama.cpp / LM Studio, default http://127.0.0.1:8080). **Localhost
   only by default**; a non-localhost `--base-url` is refused unless
   `--allow-remote` is passed (prints a warning: evidence pack leaves
   the machine). `--dry-run` prints evidence pack + prompt, sends nothing.

## Lightweight local LLM guide (explain adapter)
Recommended: **Qwen3 4B Q4** (~2.5 GB download, strong code+reasoning
for its size, runs on CPU / modest GPU). Lighter: **Llama 3.2 3B**
(~2 GB, faster, weaker reasoning). Alternative: **Phi-4-mini** (~2.5 GB).
Document-only setup via Ollama (this skill never installs/downloads):
`ollama pull qwen3:4b` then `ollama serve`, then
`explain.py <outdir> "..." --backend ollama`. Or llama.cpp/LM Studio
server + `--backend openai-compat --base-url http://127.0.0.1:8080
--model <name>`. No LLM at all: default extractive backend, or connect
any hosted LLM via MCP `explain_pack` (evidence pack only leaves via
that client's own channel — user decision, graph is sensitive).

## Outputs
- `graph.json` — universal schema v2 (below). **Sensitive architecture
  artifact**: local-only by default, never publish automatically.
- `index.html` — standalone viewer (no CDN/deps, CSP
  `default-src 'none'`, all repo-derived text escaped). Three modes:
  **Storyboard (default landing, ChatGPT winning concept 2026-12-14;
  journey semantics fixed per ChatGPT file critique same day)** — one
  **typed** journey at a time from a START node, type selector
  **Execution | Dependency | Data | Unresolved** (counts distinguish
  starts-with-a-path vs proven-terminal journeys per type), journey
  prev/next/list, "Journey 1 of N".
  Each type follows ONLY its own relations — imports never masquerade as
  execution: Execution = `rpc_calls`/`ipc_invokes`/`http_calls`/
  `http_calls_external` (connector tagged EXTERNAL)/`spawns`
  plus proven dispatch transitions (`rpc_declares`/`rpc_handles_by`/
  `ipc_handles_by` channel→handler, visibly tagged "proven dispatch
  transition"; reverse `ipc_handles` is never followed);
  Dependency = `imports` only, labelled *Static dependency path*;
  Data = DB/event edges; Unresolved = `calls_unresolved_contract`/
  `db_access_unresolved`, must end at an unresolved node, candidate
  handlers (`contract_maybe_handled_by`) shown as dashed
  "CANDIDATE HANDLER · NOT PROVEN" cards. If a start has no journey of
  the chosen type the viewer says so — nothing is substituted from
  another type. Default = best execution journey if a real one exists
  (≥3 stages), else dependency, clearly labelled. **END is claimed only
  when the terminal node is a proven end (`n.end`)**; otherwise the last
  card is DEPENDENCY LEAF / DATA LEAF / EXECUTION LEAF / UNRESOLVED and
  the header states the termination reason (leaf, card-limit with path
  continuing, or cycle back into the shown path). Compact wide cards
  sized to fit 1280×720 (max 640px, min-height 66px, padding 8px,
  16px title, 19px connectors, stage badges 01 START → …), max 7 cards
  by default (longer paths collapse middle steps into "+N steps —
  expand" with a continuous connector line through the collapse),
  connectors show
  relation + class tag only (evidence file:line lives in the inspector,
  collapsed until a card is selected), branch summaries for the selected
  card (same-type relations only), ↺ cycle markers, left outline
  (232px, journeys/unresolved, toggle hides it), clean light canvas
  (#F4F6F9; no animated dots/minimap/dotted grid; the whole graph
  sidebar `#side` and Flow/Force/Re-layout toolbar are hidden in this
  mode and search moves into the storyboard header — sidebar search
  remains for System Map / Explore; modes/journey nav remain).
  Journey builder is
  deterministic DFS over real graph edges of the chosen type only
  (direction/relation/resolution preserved), journeys ordered by
  quality. Search navigates to the typed journey/component, never
  dumps nodes.
  **System Map** — ~25 big group cards (210×68px) in strict columns
  START → UI → BRIDGE → SERVICE → DATA → EXTERNAL/END, elbow connectors,
  aggregated labels (`rpc_calls ×639`), click group to drill into members,
  A–Z Trace numbered chain strip. **Explore Graph** — dense ~220-node
  connected BFS slice, flow/force layouts, animated flow dots, minimap.
  Wheel zoom-to-cursor +/− with %, Fit/Reset, pan, drag, pinch, hover
  highlight, kind/layer filters, legend, keyboard +/−/0/Esc.
  **Node-click Explain (all modes)**: clicking any specific node/card
  (Storyboard card, System Map drill member, Explore node) opens the
  inspector with a prominent **"How this flow works"** panel for that
  node's CONNECTED nodes only (not generic A–Z): mini flow diagram
  upstream → ▶ THIS NODE (highlighted) → downstream with relation-labelled
  arrows, click a connected node to jump to it and the explanation
  updates in place; plain-English numbered steps generated
  deterministically from real edges only ("X calls this via rpc_calls",
  "This contract is declared in…", "This is handled by…", "This accesses
  table…"), grouped Execution / Data / Unresolved / Dependency / Other,
  evidence file:line + confidence/resolution per step, candidate/
  unresolved clearly UNKNOWN/not proven, imports worded dependency-only
  (never execution), reverse-duplicate `rpc_handles`/`ipc_handles`
  hidden, bounded top 8 upstream + 8 downstream by class priority with
  "+N more — expand" and upstream/downstream counts. Extractive and
  offline inside the HTML (CSP unchanged, no LLM/network); LLM wording
  stays outside via MCP `explain_pack` / Ollama explain adapter.
- `REPORT.md` — stack, starts, ends, counts, unresolved contracts,
  report-only hypotheses (non-authoritative, never graph edges), appendix
  of broad DB candidates (no edge emitted), verify commands.
- `shards/manifest.json` + `shards/<language-or-module>.json` — sharded
  index; `contract-index.json` — inverted index contract → callers /
  handlers / declared. `.unwire-cache/` — incremental fragments keyed by
  file hash + extractor/schema version; deleted/changed files invalidate
  their nodes/edges and dependent resolution (recomputed joins).

## Schema (schema_version 2.0)
Node: `id, stable_id, kind, name, language, file, line, layer, start, end,
summary, service, process, environment, aliases, lifecycle, owner, tags,
contract_role`. Kinds include file, module, manifest, ipc_channel,
rpc_method, http_route, db_table, db_connection, db_access_unresolved,
contract_unresolved, env_var, docker_service, port, event_topic, external,
function, spring_controller/service/repository/entity/listener/bean,
angular_component/service/module/route, pulumi_resource/output,
cdk_construct/output, tf_*, ansible_*, k8s_*, helm_*, cfn_*.
Layers: start, ui, bridge, service, data, external, deployment, test.
Edge: `from, to, stable_id, relation, evidence (relative file:line),
extractor, extractor_version, rule_id, confidence, resolution_status
(resolved|unresolved|dynamic_registry|candidate), observation_status
(static_only|observed|confirmed|contradicted), contract, scope, data_kind`.
Ownership/blast-radius are derived by traversal, never extracted facts.

## Confidence / resolution rules (hard)
- `certain`: exact contract match in source text. `likely`: pattern match
  that can over/under-connect. `inferred`: reserved; extractor emits none.
- NEVER invent an edge. Unmatched/dynamic contracts become explicit
  `contract_unresolved` nodes with `calls_unresolved_contract` edges;
  deterministic candidates only (constant-map/registry/decorator/
  route-table/prefix-dispatcher evidence) via `contract_maybe_handled_by` /
  `contract_dispatched_via` with resolution_status candidate /
  dynamic_registry (registry identified ≠ runtime executed). LLM
  hypotheses are report-only.
- DB precision tiers, no fan-out: explicit SQL / ORM mapping / DDL =
  certain table edge (logical edges deduped with evidence_count);
  repository/model = likely with mapping-rule evidence; connection /
  client / session = connection-level only, **never displayed as
  table-level**; dynamic SQL = `db_access_unresolved`; loose SQL-window
  mentions are appendix-only broad candidates, no edge.
- Runtime overlay confirms/contradicts via observation_status; it creates
  edges only for explicit contract identifiers in the runtime record, and
  absence of runtime traffic never disproves a static edge.

## Security / redaction
Redaction runs **before serialization** (graph/report/HTML/shards all derive
from the redacted graph). Profiles: `full` (still secret-literal redacted),
`redacted` (default: relative paths, secret/connection-string/Bearer/key
literals redacted incl. inside node ids, env NAMES only), `summary-only`
(names/files/ids hashed, summaries dropped). Secret-leak scan in
`verify.py` + tests over graph.json/REPORT.md/index.html/contract-index.
Skips .git, node_modules, dist, target, build, assets, lockfiles, .env*,
files >2MB; symlinks not followed out of tree by os.walk defaults; no
project code executed/imported/built; no external LLM/network by default.

## Coverage
Code: Rust, TypeScript/JavaScript/React, Electron, Python, Go,
Java/Spring (controllers/mappings with class prefix, DI, service/
repository, JPA entities/@Table, Kafka/Rabbit/JMS listeners, HTTP
clients, SpringApplication.run), Angular (components, @Injectable
services, NgModule, routes→component, constructor DI, HttpClient),
C/C++/CMake entry+route patterns only (deep C/C++ is CUT).
Contracts: Electron IPC/preload, JSON-RPC declared/called/handled,
HTTP routes/clients, DB tiers above, spawn, env names, Docker/compose,
event topics, constant-map registries, prefix dispatchers.
IaC (same graph): Terraform/OpenTofu, Ansible (playbooks incl. import_playbook wrappers -> ansible_imports, FQCN modules e.g. paloaltonetworks.panos.* -> external module + ansible_manages_via, vars_files/include_tasks), Kubernetes/Helm,
CloudFormation, **Pulumi** (resources, stack outputs), **CDK**
(constructs, CfnOutput). Secrets names-only; tfstate never parsed.
Tree-sitter: optional precision adapter, detected if already installed,
never installed by this skill; absent → deterministic fallback, recorded
in meta.tree_sitter. LSP/SCIP: optional enrichment, not bundled.
CUT (agreed, do not build): Chef, Puppet, Packer, deep C/C++, full
taint/data-flow.
Known misses: computed names beyond registry/prefix evidence, reflection,
runtime-registered routes, macro-generated dispatch, minified code.

## Tests
`python3 -m unittest discover -s tests -v` — v1 fixtures (Electron IPC,
Rust JSON-RPC, Python, Go, DB, Docker, Terraform, Ansible, K8s) + v2
fixtures (unresolved/registry, DB no-fan-out, secret-leak scan all
outputs, summary-only, Java/Spring, Angular, Pulumi/CDK, function opt-in,
runtime overlay, shards/contract-index, MCP smoke + explain_pack, explain adapter
(evidence citations/bounds, extractive cites, prompt rules, localhost
guard, mock Ollama/OpenAI-compat stub), node-click explain panel
(markers + Node-stub simulation of auth.login steps), incremental
deleted-file invalidation).
