#!/usr/bin/env python3
"""Verify an unwire v2 graph.json: schema_version, stable IDs, evidence, confidence,
resolution/observation status, redaction profile, secret-pattern scan, no dangling edges."""
import json, re, sys, collections
SECRET=re.compile(r'(?i)(postgres(?:ql)?|mysql|mongodb|redis)://[^\s\"]+:[^\s\"]+@|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._~+/=-]{12,}|(api[_-]?key|password|secret)\s*[:=]\s*(?!\[REDACTED\])[^\s\",;]{4,}')
def main(path):
    raw = open(path).read(); g = json.loads(raw); nodes = {n["id"]: n for n in g["nodes"]}
    errs = []
    if g.get("meta", {}).get("schema_version") != "2.0": errs.append("schema_version != 2.0")
    if g.get("meta", {}).get("redaction_profile") not in ("full","redacted","summary-only"):
        errs.append("missing/invalid redaction_profile")
    if SECRET.search(raw): errs.append("secret-like literal found in graph.json")
    for n in g["nodes"]:
        for k in ("id","stable_id","kind","name","language","file","line","layer","start","end"):
            if k not in n: errs.append(f"node {n.get('id')} missing {k}")
    for e in g["edges"]:
        if e["from"] not in nodes: errs.append(f"dangling from {e['from']}")
        if e["to"] not in nodes: errs.append(f"dangling to {e['to']}")
        if ":" not in e.get("evidence",""): errs.append(f"edge without file:line {e}")
        if e.get("confidence") not in ("certain","likely","inferred"):
            errs.append(f"bad confidence {e}")
        if not e.get("extractor"): errs.append(f"edge without extractor {e}")
        if not e.get("stable_id"): errs.append(f"edge without stable_id {e}")
        if e.get("resolution_status") not in ("resolved","unresolved","dynamic_registry","candidate"):
            errs.append(f"bad resolution_status {e}")
        if e.get("observation_status") not in ("static_only","observed","confirmed","contradicted"):
            errs.append(f"bad observation_status {e}")
    print(f"nodes={len(g['nodes'])} edges={len(g['edges'])} "
          f"starts={sum(n['start'] for n in g['nodes'])} ends={sum(n['end'] for n in g['nodes'])}")
    print("by_kind", dict(collections.Counter(n['kind'] for n in g['nodes'])))
    print("by_confidence", dict(collections.Counter(e['confidence'] for e in g['edges'])))
    if errs:
        print("FAIL", len(errs)); [print(" -", e) for e in errs[:20]]; return 1
    print("OK: schema v2, stable IDs, evidence, confidence, resolution/observation, redaction, no secrets, no dangling edges"); return 0
if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "graph.json"))
