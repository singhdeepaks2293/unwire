#!/usr/bin/env python3
"""Unwire MCP query server (stdio JSON-RPC, stdlib only).

Usage: mcp_server.py <graph.json | outdir>
Tools: search, node, neighbors, trace, unresolved, explain_pack.
Reads graph.json (or <outdir>/graph.json + contract-index.json). Local only.
"""
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from explain import build_pack, build_prompt

def load(path):
    p = Path(path)
    if p.is_dir(): p = p / "graph.json"
    return json.loads(p.read_text(encoding="utf-8"))

TOOLS = [
    {"name": "search", "description": "Search nodes by substring of name/id/kind",
     "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "limit": {"type": "integer"}}, "required": ["query"]}},
    {"name": "node", "description": "Get one node by id",
     "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}},
    {"name": "neighbors", "description": "Upstream/downstream edges of a node",
     "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}, "limit": {"type": "integer"}}, "required": ["id"]}},
    {"name": "trace", "description": "BFS trace from a node (bounded depth)",
     "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}, "depth": {"type": "integer"}}, "required": ["id"]}},
    {"name": "explain_pack", "description": "Bounded cited evidence pack + hard-rules prompt for a question/node; the connected LLM explains ONLY from this evidence, citing [E#]",
     "inputSchema": {"type": "object", "properties": {"question": {"type": "string"}, "node": {"type": "string"}, "max_nodes": {"type": "integer"}, "max_edges": {"type": "integer"}}, "required": ["question"]}},
    {"name": "unresolved", "description": "List contract_unresolved nodes and unmatched contracts",
     "inputSchema": {"type": "object", "properties": {}}},
]

class Server:
    def __init__(self, graph):
        self.g = graph
        self.nodes = {n["id"]: n for n in graph["nodes"]}
    def call(self, name, args):
        args = args or {}
        if name == "search":
            q = str(args.get("query", "")).lower(); limit = int(args.get("limit", 20))
            return [n for n in self.g["nodes"]
                    if q in n["name"].lower() or q in n["id"].lower() or q in n["kind"]][:limit]
        if name == "node":
            return self.nodes.get(args.get("id")) or {"error": "not found"}
        if name == "neighbors":
            nid = args.get("id"); limit = int(args.get("limit", 60))
            return {"node": self.nodes.get(nid),
                    "upstream": [e for e in self.g["edges"] if e["to"] == nid][:limit],
                    "downstream": [e for e in self.g["edges"] if e["from"] == nid][:limit]}
        if name == "trace":
            start = args.get("id"); depth = min(int(args.get("depth", 4)), 8)
            seen = {start: 0}; frontier = [start]; hops = []
            for d in range(depth):
                nxt = []
                for cur in frontier:
                    for e in self.g["edges"]:
                        if e["from"] == cur and e["to"] not in seen:
                            seen[e["to"]] = d + 1; hops.append(e); nxt.append(e["to"])
                frontier = nxt
                if not frontier or len(seen) > 400: break
            return {"start": start, "depth": depth,
                    "nodes": [self.nodes[i] for i in seen if i in self.nodes], "edges": hops}
        if name == "explain_pack":
            pack = build_pack(self.g, str(args.get("question", "")),
                              args.get("node"),
                              min(int(args.get("max_nodes", 24)), 60),
                              min(int(args.get("max_edges", 40)), 100))
            return {"pack": pack, "prompt": build_prompt(pack)}
        if name == "unresolved":
            return {"unresolved_nodes": [n for n in self.g["nodes"] if n["kind"] == "contract_unresolved"],
                    "unmatched": self.g["meta"].get("unmatched", {})}
        return {"error": f"unknown tool {name}"}

def main(argv=None):
    argv = argv or sys.argv[1:]
    if not argv:
        print("usage: mcp_server.py <graph.json|outdir>", file=sys.stderr); return 2
    srv = Server(load(argv[0]))
    for line in sys.stdin:
        if not line.strip(): continue
        try: req = json.loads(line)
        except Exception: continue
        method = req.get("method", ""); rid = req.get("id")
        if method == "initialize":
            result = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                      "serverInfo": {"name": "unwire", "version": "2.0.0"}}
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            params = req.get("params", {})
            out = srv.call(params.get("name"), params.get("arguments"))
            result = {"content": [{"type": "text", "text": json.dumps(out)}], "isError": False}
        elif method == "ping":
            result = {}
        else:
            if rid is None: continue
            print(json.dumps({"jsonrpc": "2.0", "id": rid,
                              "error": {"code": -32601, "message": f"method not found: {method}"}}), flush=True)
            continue
        if rid is not None:
            print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": result}), flush=True)
    return 0

if __name__ == "__main__":
    sys.exit(main())
