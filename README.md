# Unwire

Understand any project A–Z: where code starts, where it ends, and how
everything is wired together — as a graphical, explained map.

Unwire statically extracts a deterministic contract graph from a polyglot
codebase (Rust, TypeScript/React/Electron, Python, Go, Java/Spring,
Angular) plus its infrastructure (Terraform/OpenTofu, Ansible,
Kubernetes/Helm, CloudFormation, Pulumi, CDK) into **one graph**:
entrypoints, IPC/JSON-RPC/HTTP contracts, database access, process
spawns, env vars (names only), Docker services, event topics — every
edge with `file:line` evidence, confidence, and resolution status.
Unmatched/dynamic contracts become explicit `contract_unresolved`
nodes; edges are never invented.

Python 3 standard library only. No installs, no network, local-only.
The target project is never run, built, or imported — static text
analysis only.

## Quickstart

```bash
git clone https://github.com/singhdeepaks2293/unwire
cd unwire
python3 scripts/unwire.py /path/to/your/project --out /tmp/unwire-out
python3 scripts/verify.py /tmp/unwire-out/graph.json
# open /tmp/unwire-out/index.html in a browser
```

Outputs: `index.html` (standalone viewer, no CDN), `graph.json`
(schema v2), `REPORT.md`, sharded index + `contract-index.json`.
Redaction is on by default (`--redaction redacted|full|summary-only`);
secret literals are scrubbed before serialization. **Treat graph
outputs as sensitive architecture artifacts — do not publish them
automatically.**

## Viewer

Three modes in one standalone HTML file (CSP `default-src 'none'`):

- **Storyboard** (default) — one typed journey at a time from a START
  node: Execution | Dependency | Data | Unresolved. Each type follows
  only its own relations; imports never masquerade as execution, and
  END is claimed only for a proven end (otherwise DEPENDENCY LEAF /
  DATA LEAF / UNRESOLVED with the termination reason).
- **System Map** — ~25 group cards in START → UI → BRIDGE → SERVICE →
  DATA → END columns with aggregated arrows; click to drill in.
- **Explore Graph** — dense node graph, flow/force layouts, zoom/pan,
  search, filters, minimap.

Clicking any node/card opens **"How this flow works"**: its connected
nodes as `upstream → THIS NODE → downstream`, with plain-English
numbered steps generated from real edges only, evidence per step.
Candidate/unresolved connections are labelled UNKNOWN / not proven.

## Example output

Real runs (graph outputs themselves are not published — see the
sensitive-artifact note above):

**Ansible — `PaloAltoNetworks/ansible-playbooks`**

```bash
git clone https://github.com/PaloAltoNetworks/ansible-playbooks
python3 scripts/unwire.py ansible-playbooks --out /tmp/unwire-panos
# open /tmp/unwire-panos/index.html
```

Result: **163 nodes / 252 edges** — all **23/23 playbooks** found
(including `import_playbook:` wrappers like `upgrade_ha_major.yml`,
which import the real playbooks), 91 tasks, and **37 external modules**
(27 `paloaltonetworks.panos.*`, plus `amazon.aws.*`, `community.aws.*`
and `ansible.builtin.*`) reached through 109 `ansible_manages_via`
edges. Clicking a playbook shows its tasks and the PAN-OS modules they
manage as one connected flow.

**Polyglot app — Electron + Rust**

On a large Electron/TypeScript + Rust codebase, Unwire produced
**1,815 nodes / 5,950 edges** in one graph: UI, preload bridge,
IPC/RPC contracts, Rust handlers, database access and Docker services.
Unmatched contracts stay explicit instead of being guessed — e.g.
194 `contract_unresolved` nodes for dynamic dispatch with no static
handler. Clicking the `auth.login` contract shows the proven flow:

```text
src/preload/preload.ts:283  --rpc_calls-->       auth.login
src/shared/ipc.ts:642       --rpc_declares-->    auth.login
auth.login                  --rpc_handles_by-->  rust/src/handlers.rs:871
```

## Explain with an LLM (optional)

The graph is the truth; an LLM only explains a bounded, cited evidence
pack (`[E1] file:line`), never the whole graph, and is hard-ruled
never to invent edges or handlers.

```bash
# No LLM (offline, extractive, every statement cited)
python3 scripts/explain.py /tmp/unwire-out "how does auth.login flow"

# Local LLM via Ollama (recommended: Qwen3 4B Q4, ~2.5 GB;
# lighter: Llama 3.2 3B; alternative: Phi-4-mini)
ollama pull qwen3:4b && ollama serve
python3 scripts/explain.py /tmp/unwire-out "how does auth.login flow" --backend ollama

# llama.cpp / LM Studio (OpenAI-compatible, localhost)
python3 scripts/explain.py /tmp/unwire-out "..." --backend openai-compat --model <name>
```

Localhost only by default; a remote `--base-url` is refused unless
`--allow-remote` is passed (evidence pack would leave the machine).

## MCP

Any MCP-capable LLM client can query the graph:

```bash
python3 scripts/mcp_server.py /tmp/unwire-out
```

Tools: `search`, `node`, `neighbors`, `trace`, `unresolved`,
`explain_pack` (bounded cited evidence + hard-rules prompt).

## Agent skill

`SKILL.md` is the operating manual for using Unwire as an agent skill
(workflow, schema, confidence/resolution rules, security, coverage).

## Tests

```bash
python3 -m unittest discover -s tests -v   # 30 tests
```

## Honest limits

- Static analysis: computed names beyond registry/prefix evidence,
  reflection, runtime-registered routes, macro-generated dispatch, and
  minified code can be missed — they surface as unresolved, not guesses.
- C/C++ is entry+route patterns only. Chef/Puppet/Packer, deep C/C++,
  and full taint/data-flow are deliberately out of scope.
- Tree-sitter is an optional precision adapter if already installed;
  it is never installed by this tool. LSP/SCIP are not bundled.
- Runtime overlay evidence can confirm/contradict static edges;
  absence of runtime traffic never disproves a static edge.

## License

No license file yet — all rights reserved by the author. Public
visibility does not grant reuse rights.
