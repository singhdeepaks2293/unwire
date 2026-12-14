#!/usr/bin/env python3
"""Unwire LLM explain adapter (stdlib only).

Deterministic evidence retrieval from graph.json + optional local LLM.
The graph is the truth; an LLM only narrates a bounded, cited evidence
pack. It never receives the whole graph and must never invent edges.

Usage:
  explain.py <outdir> "how does auth.login flow"
  explain.py <outdir> "explain this" --node auth.login
  explain.py <outdir> "..." --backend ollama --model qwen3:4b
  explain.py <outdir> "..." --backend openai-compat --base-url http://127.0.0.1:8080
  explain.py <outdir> "..." --dry-run [--json]

Backends: extractive (default, no LLM, offline), ollama, openai-compat
(llama.cpp / LM Studio). Localhost only unless --allow-remote is given:
graph.json is a sensitive architecture artifact.
"""
import argparse, json, re, sys, urllib.request, urllib.error
from collections import deque
from pathlib import Path
from urllib.parse import urlparse

EXECUTION = {"rpc_calls", "ipc_invokes", "http_calls", "http_calls_external", "spawns"}
DISPATCH = {"rpc_declares", "rpc_handles_by", "ipc_handles_by"}
DEPENDENCY = {"imports", "contains"}
DATA = {"db_accesses", "db_creates", "db_connects", "event_refs"}
UNRESOLVED = {"calls_unresolved_contract", "db_access_unresolved"}
CANDIDATE = {"contract_maybe_handled_by", "contract_dispatched_via"}
REL_WEIGHT = {}
for _r in EXECUTION: REL_WEIGHT[_r] = 0
for _r in DISPATCH: REL_WEIGHT[_r] = 1
for _r in UNRESOLVED | CANDIDATE: REL_WEIGHT[_r] = 2
for _r in DATA: REL_WEIGHT[_r] = 3
for _r in DEPENDENCY: REL_WEIGHT[_r] = 5
STOP = {"how", "does", "do", "the", "a", "an", "what", "is", "are", "explain",
        "flow", "work", "works", "happening", "happens", "when", "where",
        "which", "who", "why", "this", "that", "in", "of", "to", "from"}
SECRET_RE = re.compile(r"(?i)(bearer\s+|token\s*[=:]\s*|password\s*[=:]\s*|"
                       r"secret\s*[=:]\s*|api[_-]?key\s*[=:]\s*)\S+")

def clean(text):
    return SECRET_RE.sub(r"\1[REDACTED]", str(text or ""))

def rel_class(relation):
    if relation in EXECUTION: return "execution"
    if relation in DISPATCH: return "proven-dispatch"
    if relation in UNRESOLVED: return "unresolved"
    if relation in CANDIDATE: return "candidate-not-proven"
    if relation in DATA: return "data"
    if relation in DEPENDENCY: return "dependency"
    return "other"

def load_graph(path):
    p = Path(path)
    if p.is_dir(): p = p / "graph.json"
    return json.loads(p.read_text(encoding="utf-8"))

def _score(node, terms, raw):
    name, nid = node.get("name", "").lower(), node.get("id", "").lower()
    if raw and (raw == name or raw == nid): return 100
    s = 0
    if raw and raw in name: s += 50
    if raw and raw in nid: s += 40
    for t in terms:
        if t == name: s += 30
        elif t in name: s += 12
        elif t in nid: s += 8
        elif t in node.get("kind", ""): s += 2
    return s

def search_nodes(graph, query, limit=5):
    raw = (query or "").strip().lower()
    terms = [t for t in re.split(r"[^a-z0-9_.:/-]+", raw) if t and t not in STOP]
    scored = [( _score(n, terms, raw), n) for n in graph["nodes"]]
    scored = [(s, n) for s, n in scored if s > 0]
    scored.sort(key=lambda x: (-x[0], x[1]["id"]))
    return [n for _, n in scored[:limit]]

def build_pack(graph, question, node=None, max_nodes=24, max_edges=40):
    """Bounded deterministic retrieval: seeds -> BFS both directions,
    execution/dispatch edges first. Returns cited facts only."""
    nodes = {n["id"]: n for n in graph["nodes"]}
    out_adj, in_adj = {}, {}
    for e in graph["edges"]:
        out_adj.setdefault(e["from"], []).append(e)
        in_adj.setdefault(e["to"], []).append(e)
    for adj in (out_adj, in_adj):
        for k in adj:
            adj[k].sort(key=lambda e: (REL_WEIGHT.get(e["relation"], 4),
                                       e["relation"], e["from"], e["to"]))
    if node:
        seeds = search_nodes(graph, node, limit=1)
    else:
        seeds = search_nodes(graph, question, limit=5)
        exact = [n for n in seeds if n.get("name", "").lower() in question.lower()]
        if exact: seeds = exact[:1]  # precise question -> single seed, no noise
    seed_ids = [n["id"] for n in seeds]
    chosen_edges, seen_e, dist = [], set(), {s: 0 for s in seed_ids}
    q = deque(seed_ids)
    while q and len(chosen_edges) < max_edges:
        cur = q.popleft()
        if dist[cur] >= 4: continue
        if dist[cur] > 0 and nodes.get(cur, {}).get("kind") in ("file", "module"):
            continue  # file nodes are leaves: their other edges are not
                      # evidence about the seed contract (avoids noise)
        for e in out_adj.get(cur, []) + in_adj.get(cur, []):
            if e["relation"] in ("rpc_handles", "ipc_handles"):
                continue  # reverse duplicate of *_handles_by
            if rel_class(e["relation"]) in ("unresolved", "candidate-not-proven") and \
               sum(1 for _, x in chosen_edges
                   if rel_class(x["relation"]) in ("unresolved", "candidate-not-proven")) >= 5:
                continue  # cap unknown noise; count still in graph/report
            key = (e["from"], e["to"], e["relation"], e.get("evidence", ""))
            if key in seen_e: continue
            other = e["to"] if e["from"] == cur else e["from"]
            if other not in dist and len(dist) >= max_nodes: continue
            seen_e.add(key); chosen_edges.append((dist[cur], e))
            if other not in dist:
                dist[other] = dist[cur] + 1; q.append(other)
            if len(chosen_edges) >= max_edges: break
    chosen_edges.sort(key=lambda x: (x[0], REL_WEIGHT.get(x[1]["relation"], 4),
                                     x[1]["relation"], x[1]["from"], x[1]["to"]))
    facts = []
    for nid in sorted(dist, key=lambda i: (dist[i], i)):
        n = nodes.get(nid)
        if not n: continue
        loc = f"{n.get('file','')}:{n.get('line','')}" if n.get("file") else "no file"
        role = "START " if n.get("start") else ("END " if n.get("end") else "")
        facts.append({"citation": f"E{len(facts)+1}", "kind": "node", "id": nid,
                      "text": clean(f"{role}{n.get('kind','node')} '{n.get('name',nid)}' "
                                    f"layer={n.get('layer','')} at {loc}. "
                                    f"{n.get('summary','')}").strip()})
    for _, e in chosen_edges:
        a = nodes.get(e["from"], {}).get("name", e["from"])
        b = nodes.get(e["to"], {}).get("name", e["to"])
        facts.append({"citation": f"E{len(facts)+1}", "kind": "edge",
                      "relation": e["relation"], "class": rel_class(e["relation"]),
                      "from": e["from"], "to": e["to"],
                      "evidence": e.get("evidence", ""),
                      "confidence": e.get("confidence", ""),
                      "resolution_status": e.get("resolution_status", ""),
                      "text": clean(f"'{a}' --{e['relation']}--> '{b}' "
                                    f"[{rel_class(e['relation'])}] "
                                    f"evidence {e.get('evidence','?')} "
                                    f"confidence={e.get('confidence','?')} "
                                    f"resolution={e.get('resolution_status','?')}")})
    unresolved = [f for f in facts if f.get("class") in ("unresolved", "candidate-not-proven")]
    return {"question": question, "seeds": seed_ids,
            "node_count": len(dist), "edge_count": len(chosen_edges),
            "bounded": {"max_nodes": max_nodes, "max_edges": max_edges},
            "facts": facts, "unresolved_citations": [f["citation"] for f in unresolved]}

HARD_RULES = """You explain a codebase ONLY from the evidence pack below.
HARD RULES:
- Every claim must cite its evidence like [E3]. No citation = do not say it.
- Never invent an edge, handler, call, file, or behaviour not in evidence.
- Unresolved contracts are UNKNOWN: say the handler/flow is not proven.
- Candidate handlers (contract_maybe_handled_by) are NOT proven handlers.
- Distinguish dependency (imports) from execution (calls/dispatch/spawn):
  an import chain is not a runtime flow.
- Connection-level DB access is not table-level access.
- If evidence is insufficient, say so plainly instead of guessing."""

def build_prompt(pack):
    lines = [HARD_RULES, "", f"Question: {pack['question']}", "", "Evidence pack:"]
    lines += [f"[{f['citation']}] {f['text']}" for f in pack["facts"]]
    if not pack["facts"]:
        lines.append("(no matching evidence in graph)")
    lines += ["", "Answer in plain language: what happens, step by step, "
              "then what is unknown/unresolved. Cite [E#] on every claim."]
    return "\n".join(lines)

def extractive_explain(pack):
    """No-LLM template explanation; every statement cited."""
    facts = pack["facts"]
    if not facts:
        return ("No matching evidence in the graph for this question, so "
                "nothing can be explained without guessing.")
    edges = [f for f in facts if f["kind"] == "edge"]
    out = [f"Explanation from graph evidence only ({pack['node_count']} nodes, "
           f"{pack['edge_count']} edges retrieved) [{facts[0]['citation']}].", ""]
    for title, classes in (("Execution / dispatch flow", ("execution", "proven-dispatch")),
                           ("Data access", ("data",)),
                           ("Dependencies (not runtime flow)", ("dependency",)),
                           ("Other wiring", ("other",))):
        sel = [f for f in edges if f["class"] in classes]
        if sel:
            out.append(title + ":")
            out += [f"- {f['text']} [{f['citation']}]" for f in sel]
            out.append("")
    unk = [f for f in edges if f["class"] in ("unresolved", "candidate-not-proven")]
    out.append("Unknown / not proven:")
    if unk:
        out += [f"- UNKNOWN or candidate only, not a proven handler: "
                f"{f['text']} [{f['citation']}]" for f in unk]
    else:
        out.append(f"- No unresolved contract in the retrieved evidence "
                   f"[{facts[0]['citation']}].")
    return "\n".join(out).strip()

def guard_base_url(url, allow_remote=False):
    host = (urlparse(url).hostname or "").lower()
    if host in ("localhost", "127.0.0.1", "::1"):
        return url.rstrip("/")
    if not allow_remote:
        raise ValueError(f"refusing non-localhost LLM endpoint '{host}': graph.json is "
                         "sensitive; pass --allow-remote only if you accept sending "
                         "the evidence pack there")
    print(f"WARNING: sending evidence pack to REMOTE endpoint {host} "
          "(graph architecture data leaves this machine)", file=sys.stderr)
    return url.rstrip("/")

def _post_json(url, payload, timeout=120):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())

def call_ollama(base_url, model, prompt, timeout=120):
    data = _post_json(base_url + "/api/chat",
                      {"model": model, "stream": False,
                       "messages": [{"role": "user", "content": prompt}]}, timeout)
    return data["message"]["content"]

def call_openai_compat(base_url, model, prompt, timeout=120):
    data = _post_json(base_url + "/v1/chat/completions",
                      {"model": model,
                       "messages": [{"role": "user", "content": prompt}]}, timeout)
    return data["choices"][0]["message"]["content"]

def main(argv=None):
    ap = argparse.ArgumentParser(description="Explain Unwire graph evidence (local LLM optional)")
    ap.add_argument("outdir"); ap.add_argument("question")
    ap.add_argument("--node", help="focus node name/id instead of question search")
    ap.add_argument("--backend", choices=["extractive", "ollama", "openai-compat"],
                    default="extractive")
    ap.add_argument("--model", default="qwen3:4b")
    ap.add_argument("--base-url", help="default http://127.0.0.1:11434 (ollama) / :8080")
    ap.add_argument("--allow-remote", action="store_true")
    ap.add_argument("--dry-run", action="store_true", help="print evidence pack + prompt only")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--max-nodes", type=int, default=24)
    ap.add_argument("--max-edges", type=int, default=40)
    ap.add_argument("--timeout", type=int, default=120)
    a = ap.parse_args(argv)
    pack = build_pack(load_graph(a.outdir), a.question, a.node, a.max_nodes, a.max_edges)
    prompt = build_prompt(pack)
    if a.dry_run:
        print(json.dumps({"pack": pack, "prompt": prompt}, indent=2) if a.json
              else prompt)
        return 0
    if a.backend == "extractive":
        answer = extractive_explain(pack)
    else:
        base = guard_base_url(a.base_url or ("http://127.0.0.1:11434"
                              if a.backend == "ollama" else "http://127.0.0.1:8080"),
                              a.allow_remote)
        try:
            answer = (call_ollama if a.backend == "ollama"
                      else call_openai_compat)(base, a.model, prompt, a.timeout)
        except (urllib.error.URLError, KeyError, IndexError, ValueError) as e:
            print(f"LLM backend error ({a.backend} at {base}, model {a.model}): {e}\n"
                  "Is the local server running and model pulled? "
                  "Falling back is NOT automatic; rerun with --backend extractive.",
                  file=sys.stderr)
            return 1
    if a.json:
        print(json.dumps({"answer": answer, "pack": pack}, indent=2))
    else:
        print(answer)
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr); sys.exit(2)
