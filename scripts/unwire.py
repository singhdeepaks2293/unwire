#!/usr/bin/env python3
"""Unwire v2: deterministic A-Z codebase graph extractor (stdlib only).

Scans a project as TEXT (never executes project code), extracts entrypoints,
files/modules and cross-boundary contracts (Electron IPC, JSON-RPC methods,
HTTP routes/clients, DB tables/SQL, subprocess spawn, env vars, Docker
services/ports, event topics) into a universal graph.json + REPORT.md +
standalone interactive index.html. Every edge carries evidence file:line,
extractor name and confidence certain|likely|inferred. No edge is invented:
an edge exists only where a concrete pattern matched in source text.
Secret values are never copied: env var NAMES only; .env files are skipped.
"""
import argparse, collections, copy, hashlib, html, json, os, re, sys
from pathlib import Path

EXCLUDE_DIRS = {".git", "node_modules", "dist", "target", ".next", "build",
                "__pycache__", ".venv", "venv", "vendor", "assets", ".codegraph",
                "coverage", ".turbo", "out", "bin", "obj", ".terraform", ".ansible", ".terragrunt-cache"}
EXCLUDE_FILES = {".env", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
                 "Cargo.lock", "go.sum", "poetry.lock", "uv.lock"}
SRC_EXT = {".rs": "rust", ".ts": "typescript", ".tsx": "typescript",
           ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript",
           ".cjs": "javascript", ".py": "python", ".go": "go",
           ".java": "java", ".c": "c", ".h": "c", ".cpp": "cpp", ".hpp": "cpp",
           ".cc": "cpp", ".cs": "csharp", ".rb": "ruby", ".php": "php",
           ".kt": "kotlin", ".swift": "swift", ".vue": "vue", ".svelte": "svelte"}
MANIFESTS = ["package.json", "Cargo.toml", "go.mod", "pyproject.toml",
             "requirements.txt", "pom.xml", "build.gradle", "CMakeLists.txt",
             "angular.json", "vite.config.ts", "vite.config.js",
             "docker-compose.yml", "docker-compose.yaml",
             "docker-compose.web.yml", "Dockerfile", "Dockerfile.web"]
TEST_RE = re.compile(r"(^|/)(tests?|__tests__|spec|fixtures?)(/|$)|(_test\.|\.test\.|\.spec\.|test_)", re.I)
SCHEMA_VERSION = "2.0"; EXTRACTOR_VERSION = "2.0.0"
SECRET_PATTERNS = [
    (re.compile(r"(?i)\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s\"']+"), r"\1://[REDACTED]"),
    (re.compile(r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|secret|private[_-]?key)\s*[:=]\s*[^\s\"',;]+"), r"\1=[REDACTED]"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer [REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED-AWS-KEY]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "[REDACTED-PRIVATE-KEY]"),
    (re.compile(r"(?i)([?&](?:token|key|password|secret)=)[^&\s\"']+"), r"\1[REDACTED]"),
]
def redact_text(v):
    if not isinstance(v, str): return v
    for pat, sub in SECRET_PATTERNS: v = pat.sub(sub, v)
    v = re.sub(r"(?<![\w.-])/(?:home|Users)/[^\s\"']+", "[REDACTED-PATH]", v)
    return v
def stable_id(*parts):
    return hashlib.sha1("|".join(str(x) for x in parts).encode()).hexdigest()[:16]
def tree_sitter_status():
    try:
        import tree_sitter  # noqa
        return {"available": True, "mode": "detected; grammar packages not bundled, regex/contract extractors remain authoritative"}
    except Exception:
        return {"available": False, "mode": "not installed; deterministic fallback (no install attempted)"}


def layer_of(rel, kind="file"):
    p = rel.lower()
    if TEST_RE.search(p): return "test"
    if kind in ("db_table",): return "data"
    if kind in ("external", "env_var"): return "external"
    if kind in ("docker_service", "port"): return "deployment"
    if kind.startswith(("tf_", "ansible_", "k8s_", "helm_", "cfn_", "pulumi_", "cdk_")): return "deployment"
    if kind in ("contract_unresolved", "db_access_unresolved", "db_connection"): return "bridge" if kind=="contract_unresolved" else "data"
    if kind.startswith(("spring_", "angular_")): return "service" if kind!="angular_component" else "ui"
    if kind == "function": return "service"
    if kind in ("ipc_channel",): return "bridge"
    if kind in ("rpc_method", "http_route", "event_topic"): return "bridge"
    if any(s in p for s in ("renderer", "pages/", "components/", "src/app/", "frontend", "/ui/")): return "ui"
    if any(s in p for s in ("preload", "bridge", "shared/ipc", "webbridge", "api.ts", "client")): return "bridge"
    if any(s in p for s in ("docker", "compose", "deploy", ".github/workflows")): return "deployment"
    if any(s in p for s in ("migration", "schema", "models", "repository", "/db/", "database")): return "data"
    return "service"

def module_of(rel):
    parts = rel.split("/")
    if len(parts) == 1: return "(root)"
    # group: top-2 dirs for src/*, else top dir (+sub for relay/rust etc.)
    if parts[0] in ("src", "rust", "relay", "python-sdk", "scripts", "tests") and len(parts) > 2:
        return "/".join(parts[:2])
    return parts[0]

class Graph:
    def __init__(self, root_name):
        self.nodes = {}; self.edges = []; self._edge_keys = set()
        self.root_name = root_name
    def node(self, nid, kind, name, language="", file="", line=0, layer=None,
             start=False, end=False, summary=""):
        nid = redact_text(nid)
        n = self.nodes.get(nid)
        if n is None:
            n = {"id": nid, "stable_id": stable_id(kind, nid), "kind": kind,
                 "name": redact_text(name), "language": language,
                 "file": file, "line": line, "layer": layer or layer_of(file, kind),
                 "start": start, "end": end, "summary": redact_text(summary),
                 "service": "", "process": "", "environment": "", "aliases": [],
                 "lifecycle": "start" if start else "external" if end else "long_running",
                 "owner": "", "tags": [], "contract_role": ""}
            self.nodes[nid] = n
        else:
            n["start"] = n["start"] or start; n["end"] = n["end"] or end
            if not n["file"] and file: n["file"], n["line"] = file, line
        return n
    def edge(self, frm, to, relation, evidence, extractor, confidence="certain",
             resolution_status="resolved", observation_status="static_only", attrs=None):
        frm, to = redact_text(frm), redact_text(to)
        if frm == to: return
        key = (frm, to, relation, evidence)
        if key in self._edge_keys: return
        self._edge_keys.add(key)
        e = {"from": frm, "to": to, "relation": relation,
             "evidence": redact_text(evidence), "extractor": extractor,
             "extractor_version": EXTRACTOR_VERSION, "rule_id": extractor,
             "confidence": confidence, "resolution_status": resolution_status,
             "observation_status": observation_status,
             "stable_id": stable_id(frm, to, relation, evidence),
             "contract": {}, "scope": {}, "data_kind": "command"}
        if attrs: e.update(attrs)
        self.edges.append(e)

def read_text(p):
    try:
        if p.stat().st_size > 2_000_000: return None
        return p.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None

def scan_files(root):
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS and not d.startswith(".git")]
        for fn in sorted(filenames):
            if fn in EXCLUDE_FILES or fn.startswith(".env"): continue
            p = Path(dirpath) / fn
            rel = str(p.relative_to(root))
            if p.suffix in SRC_EXT or fn in MANIFESTS or fn.startswith("Dockerfile") \
               or fn.startswith("docker-compose") or fn in ("index.html",) \
               or p.suffix in (".tf", ".tfvars", ".yaml", ".yml", ".cfg") \
               or fn in ("hosts", "inventory", "ansible.cfg", "Chart.yaml") \
               or fn.endswith(".tfstate") or "inventory" in rel:
                out.append((rel, p))
    return out

# ---------- per-file extraction ----------
DOTTED = r"[a-z][a-zA-Z0-9]*(?:\.[a-zA-Z][a-zA-Z0-9]*)+"

def extract_file(g, rel, text, lang, ctx):
    fid = "file:" + rel
    lines = text.splitlines()
    is_test = bool(TEST_RE.search(rel))
    g.node(fid, "file", rel, lang, rel, 1, layer="test" if is_test else None,
           summary=f"{lang} source file, {len(lines)} lines, module {module_of(rel)}.")
    mod = "module:" + module_of(rel)
    g.node(mod, "module", module_of(rel), "", rel, 1, layer=g.nodes[fid]["layer"],
           summary=f"Module grouping files under {module_of(rel)}/.")
    g.edge(mod, fid, "contains", f"{rel}:1", "module-grouping")

    def ev(i): return f"{rel}:{i+1}"
    in_method_union = False

    for i, line in enumerate(lines):
        s = line.strip()
        # --- entrypoints ---
        if lang == "rust" and re.match(r"(pub\s+)?fn\s+main\s*\(", s):
            g.nodes[fid]["start"] = not is_test
            if not is_test: g.nodes[fid]["layer"] = "start"
            g.edge(fid, fid, "entry", ev(i), "entrypoint")  # self-edge dropped; flag is the record
            ctx["starts"].append((fid, ev(i), "Rust fn main()"))
        if lang == "go" and re.match(r"func\s+main\s*\(", s):
            g.nodes[fid]["start"] = not is_test
            if not is_test: g.nodes[fid]["layer"] = "start"
            ctx["starts"].append((fid, ev(i), "Go func main()"))
        if lang == "python" and ('__name__' in s and '__main__' in s):
            g.nodes[fid]["start"] = not is_test
            if not is_test: g.nodes[fid]["layer"] = "start"
            ctx["starts"].append((fid, ev(i), "Python __main__ guard"))
        if lang in ("typescript", "javascript") and ("app.whenReady" in s or "createRoot(" in s
                or "bootstrapApplication" in s or "platformBrowserDynamic" in s
                or re.search(r"\.listen\s*\(", s) and "server" in s.lower()):
            g.nodes[fid]["start"] = not is_test
            if not is_test and g.nodes[fid]["layer"] not in ("ui",): g.nodes[fid]["layer"] = "start"
            ctx["starts"].append((fid, ev(i), "JS/TS bootstrap/listen"))
        if lang == "java" and "public static void main" in s:
            g.nodes[fid]["start"] = not is_test
            if not is_test: g.nodes[fid]["layer"] = "start"
            ctx["starts"].append((fid, ev(i), "Java main()"))

        # --- Electron IPC ---
        for m in re.finditer(r'ipcMain\.(?:handle|on)\(\s*["\']([^"\']+)["\']', line):
            nid = "ipc:" + m.group(1)
            g.node(nid, "ipc_channel", m.group(1), "", rel, i+1, layer="bridge",
                   summary=f"Electron IPC channel {m.group(1)}.")
            g.edge(fid, nid, "ipc_handles", ev(i), "electron-ipc")
            ctx["ipc_handlers"].add(m.group(1))
        for m in re.finditer(r'ipcRenderer\.(?:invoke|send)\(\s*["\']([^"\']+)["\']', line):
            nid = "ipc:" + m.group(1)
            g.node(nid, "ipc_channel", m.group(1), "", rel, i+1, layer="bridge",
                   summary=f"Electron IPC channel {m.group(1)}.")
            g.edge(fid, nid, "ipc_invokes", ev(i), "electron-ipc")
            ctx["ipc_callers"].add(m.group(1))
        for m in re.finditer(r'(?:webContents\.send|ipcRenderer\.on)\(\s*["\']([^"\']+)["\']', line):
            nid = "ipc:" + m.group(1)
            g.node(nid, "ipc_channel", m.group(1), "", rel, i+1, layer="bridge",
                   summary=f"Electron IPC push channel {m.group(1)}.")
            g.edge(fid, nid, "ipc_push_or_listen", ev(i), "electron-ipc")
        for m in re.finditer(r'exposeInMainWorld\(\s*["\']([^"\']+)["\']', line):
            nid = "external:window." + m.group(1)
            g.node(nid, "external", "window." + m.group(1), "", rel, i+1, layer="bridge",
                   summary=f"Preload bridge exposed to renderer as window.{m.group(1)}.")
            g.edge(fid, nid, "exposes_bridge", ev(i), "electron-preload")

        # --- JSON-RPC / method contracts ---
        # Rust dispatch arm:  "auth.login" => handler(...)
        for m in re.finditer(r'"(' + DOTTED + r')"\s*=>', line):
            if lang == "rust":
                meth = m.group(1); nid = "rpc:" + meth
                g.node(nid, "rpc_method", meth, "", rel, i+1, layer="bridge",
                       summary=f"JSON-RPC method {meth} dispatched in Rust.")
                g.edge(fid, nid, "rpc_handles", ev(i), "rust-dispatch")
                ctx["rpc_handlers"].add(meth)
        # TS type-union declaration inside a *Method alias:  | "auth.login"
        if re.search(r'type\s+\w*Method\s*=', line): in_method_union = True
        elif in_method_union and line.strip().endswith(';'): in_method_union = False
        for m in (re.finditer(r'^\s*\|\s*"(' + DOTTED + r')"', line) if in_method_union else []):
            meth = m.group(1); nid = "rpc:" + meth
            g.node(nid, "rpc_method", meth, "", rel, i+1, layer="bridge",
                   summary=f"Declared RPC method {meth} (typed contract).")
            g.edge(fid, nid, "rpc_declares", ev(i), "ts-method-union")
            ctx["rpc_declared"].add(meth)
        # Client calls: invoke("auth.login") / call("x.y") / rpc("x.y") / method: "x.y"
        for m in re.finditer(r'(?:invoke|callMethod|rpc|request|send)\s*(?:<[^>]*>)?\(\s*["\'](' + DOTTED + r')["\']', line):
            meth = m.group(1); nid = "rpc:" + meth
            g.node(nid, "rpc_method", meth, "", rel, i+1, layer="bridge",
                   summary=f"RPC method {meth} called from client code.")
            g.edge(fid, nid, "rpc_calls", ev(i), "rpc-client-call")
            ctx["rpc_callers"].add(meth)
        for m in re.finditer(r'"method"\s*:\s*"(' + DOTTED + r')"|method\s*:\s*"(' + DOTTED + r')"', line):
            meth = m.group(1) or m.group(2); nid = "rpc:" + meth
            g.node(nid, "rpc_method", meth, "", rel, i+1, layer="bridge",
                   summary=f"RPC method {meth} sent as JSON-RPC method field.")
            g.edge(fid, nid, "rpc_calls", ev(i), "jsonrpc-method-field")
            ctx["rpc_callers"].add(meth)
        # Python handler registration: @handler("x.y") / register("x.y")
        if lang == "python":
            for m in re.finditer(r'(?:handler|register|dispatch)\s*\(\s*["\'](' + DOTTED + r')["\']', line):
                meth = m.group(1); nid = "rpc:" + meth
                g.node(nid, "rpc_method", meth, "", rel, i+1, layer="bridge",
                       summary=f"RPC method {meth} handled in Python.")
                g.edge(fid, nid, "rpc_handles", ev(i), "python-handler")
                ctx["rpc_handlers"].add(meth)

        # --- HTTP routes (server) ---
        route_patterns = [
            (r'\.route\(\s*"([^"]+)"', "axum-route"),
            (r'(?:app|router|server)\.(get|post|put|patch|delete|all)\(\s*["\']([^"\']+)["\']', "express-route"),
            (r'@(?:app|router)\.(get|post|put|patch|delete)\(\s*["\']([^"\']+)["\']', "fastapi-route"),
            (r'(?:http\.HandleFunc|HandleFunc|mux\.HandleFunc|\.Handle)\(\s*"([^"]+)"', "go-http-route"),
            (r'@(?:Get|Post|Put|Patch|Delete)Mapping\(\s*"([^"]+)"', "spring-route"),
        ]
        for pat, ext in route_patterns:
            for m in re.finditer(pat, line):
                path = m.group(m.lastindex)
                if not path.startswith("/"): continue
                nid = "http:" + path
                g.node(nid, "http_route", path, "", rel, i+1, layer="bridge",
                       summary=f"HTTP route {path} served by this code.")
                g.edge(fid, nid, "http_serves", ev(i), ext)
                ctx["http_routes"].add(path)
        # --- HTTP clients ---
        for m in re.finditer(r'(?:fetch|axios\.(?:get|post|put|delete)|\.get|\.post)\(\s*["\'`](https?://[^"\'`]+|/[^"\'`]+)["\'`]', line):
            url = m.group(1)
            if url.startswith("http"):
                host = re.sub(r"https?://", "", url).split("/")[0]
                nid = "external:" + host
                g.node(nid, "external", host, "", rel, i+1, layer="external", end=True,
                       summary=f"External HTTP host {host} called from code.")
                g.edge(fid, nid, "http_calls_external", ev(i), "http-client")
            else:
                path = url.split("?")[0]
                nid = "http:" + path
                g.node(nid, "http_route", path, "", rel, i+1, layer="bridge",
                       summary=f"HTTP route {path} called from client code.")
                g.edge(fid, nid, "http_calls", ev(i), "http-client", "likely")
                ctx["http_callers"].add(path)

        # --- DB tables / SQL ---
        for m in re.finditer(r'CREATE TABLE(?:\s+IF NOT EXISTS)?\s+["\']?([A-Za-z_][A-Za-z0-9_]*)', line, re.I):
            t = m.group(1)
            if t.upper() in ("IF", "NOT", "EXISTS"): continue
            nid = "db:" + t
            g.node(nid, "db_table", t, "", rel, i+1, layer="data", end=True,
                   summary=f"Database table {t}.")
            g.edge(fid, nid, "db_creates", ev(i), "sql-ddl")
            ctx["db_tables"].add(t)
        # Tiered DB precision (v2): explicit SQL syntax on the line = certain
        # table edge; loose window-only mention = broad candidate (appendix
        # only, NO fan-out edge); dynamic SQL = db_access_unresolved.
        explicit_sql = bool(re.search(
            r'(?i)\b(SELECT\b[^;\n]*\bFROM|INSERT\s+INTO|DELETE\s+FROM|UPDATE\s+\w+\s+SET|JOIN)\s+["\'`]?[a-z_]', line))
        for m in re.finditer(r'\b(?:FROM|JOIN|INTO|UPDATE)\s+["\'`]?([a-z_][a-z0-9_]{2,})', line):
            t = m.group(1)
            if t in ("select","where","values","set","below","broken","errors","the","a","an",
                     "this","that","with","without","into","from","update","delete","insert"): continue
            if explicit_sql:
                nid = "db:" + t
                g.node(nid, "db_table", t, "", rel, i+1, layer="data", end=True,
                       summary=f"Database table {t} referenced in explicit SQL (certain tier).")
                op = "db_writes" if re.search(r'(?i)INSERT\s+INTO|UPDATE\s+' + t + r'\b|DELETE\s+FROM', line) else "db_reads"
                g.edge(fid, nid, "db_accesses", ev(i), "sql-explicit", "certain",
                       attrs={"db_tier": "certain", "db_operation": op})
                ctx.setdefault("db_explicit", set()).add(t)
            else:
                window = " ".join(lines[max(0,i-2):i+3]).upper()
                if re.search(r'\b(SELECT|INSERT|UPDATE|DELETE|CREATE TABLE)\b', window):
                    ctx.setdefault("db_broad_candidates", []).append(
                        {"file": rel, "line": i+1, "table_candidate": t,
                         "reason": "loose SQL-window mention, not explicit SQL syntax; appendix only, no edge"})
        # dynamic SQL -> unresolved, never guessed table
        if re.search(r'(?i)(SELECT|INSERT|UPDATE|DELETE)\b.*(\{[^}]+\}|\$\{|%s|\+\s*\w|format!|f["\'])', line) \
           and re.search(r'(?i)\b(FROM|INTO|UPDATE|JOIN)\b', line):
            nid = "db-unresolved:" + rel
            g.node(nid, "db_access_unresolved", f"dynamic SQL in {rel}", lang, rel, i+1, layer="data", end=True,
                   summary="Dynamic SQL: table cannot be determined statically; unresolved DB access, no table edge invented.")
            g.edge(fid, nid, "db_access_unresolved", ev(i), "sql-dynamic", "likely",
                   resolution_status="unresolved", attrs={"db_tier": "unresolved"})
        # ORM model -> table mapping (certain when explicit mapping)
        for pat, ext in [(r'@Table\s*\(\s*name\s*=\s*"([A-Za-z_][\w]*)"', "jpa-table"),
                         (r'__tablename__\s*=\s*["\']([A-Za-z_][\w]*)["\']', "sqlalchemy-table"),
                         (r'@@map\(\s*"([A-Za-z_][\w]*)"', "prisma-map")]:
            for m in re.finditer(pat, line):
                t = m.group(1); nid = "db:" + t
                g.node(nid, "db_table", t, "", rel, i+1, layer="data", end=True,
                       summary=f"Database table {t} mapped from ORM model (certain tier).")
                g.edge(fid, nid, "db_maps_model", ev(i), ext, "certain", attrs={"db_tier": "certain"})
                ctx["db_tables"].add(t)
        # repository/model usage -> likely, with mapping-rule evidence
        for m in re.finditer(r'\b([A-Z][A-Za-z0-9]*)Repository\b', line):
            ent = m.group(1)
            if ent in ("Jpa","Crud","PagingAndSorting"): continue
            nid = "db-repo:" + ent + "Repository"
            g.node(nid, "db_connection", ent + "Repository", lang, rel, i+1, layer="data", end=True,
                   summary=f"Repository {ent}Repository (likely tier; mapping rule: <Entity>Repository -> entity {ent}; NOT a table-level claim).")
            g.edge(fid, nid, "db_repository_access", ev(i), "orm-repository-rule", "likely",
                   attrs={"db_tier": "likely", "mapping_rule": "<Entity>Repository->entity", "entity": ent})
        # connection/client/session level only (never displayed as table)
        if re.search(r'(sqlite3\.connect|create_engine|ConnectionPool|JdbcTemplate|EntityManager|PrismaClient|knex\(|new Sequelize|sqlx::.*Pool|rusqlite::Connection|DriverManager\.getConnection)', line):
            nid = "db-connection:" + rel
            g.node(nid, "db_connection", f"DB connection/client in {rel}", lang, rel, i+1, layer="data", end=True,
                   summary="Database connection/client/session access; table unknown, connection-level only (not table-level).")
            g.edge(fid, nid, "db_connects", ev(i), "db-connection", "certain",
                   attrs={"db_tier": "connection"})

        # --- subprocess spawn ---
        for m in re.finditer(r'(?:Command::new|exec\.Command|subprocess\.(?:Popen|run|call)|spawn|execFile|spawnSync)\s*\(\s*["\']([^"\']+)["\']', line):
            cmd = m.group(1)
            nid = "external:process:" + cmd
            g.node(nid, "external", "process: " + cmd, "", rel, i+1, layer="external", end=True,
                   summary=f"Child process spawned: {cmd}.")
            g.edge(fid, nid, "spawns", ev(i), "subprocess-spawn")
        if re.search(r'\bspawn\s*\(\s*[A-Za-z_]', line) and lang in ("typescript", "javascript", "rust"):
            nid = "external:process:(dynamic)"
            g.node(nid, "external", "process: (dynamic path)", "", rel, i+1, layer="external", end=True,
                   summary="Child process spawned with a computed binary path (see evidence).")
            g.edge(fid, nid, "spawns", ev(i), "subprocess-spawn", "likely")

        # --- env vars (NAMES only) ---
        env_patterns = [r'process\.env\.([A-Z][A-Z0-9_]*)',
                        r'env::var\(\s*"([A-Z][A-Z0-9_]*)"',
                        r'os\.environ(?:\.get)?[\[(]\s*["\']([A-Z][A-Z0-9_]*)',
                        r'os\.getenv\(\s*["\']([A-Z][A-Z0-9_]*)',
                        r'os\.Getenv\(\s*"([A-Z][A-Z0-9_]*)"',
                        r'System\.getenv\(\s*"([A-Z][A-Z0-9_]*)"']
        for pat in env_patterns:
            for m in re.finditer(pat, line):
                name = m.group(1); nid = "env:" + name
                g.node(nid, "env_var", name, "", rel, i+1, layer="external", end=True,
                       summary=f"Environment variable {name} read by code (name only, no value).")
                g.edge(fid, nid, "reads_env", ev(i), "env-read")

        # --- event topics ---
        for m in re.finditer(r'["\']([a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+\.v\d+)["\']', line):
            topic = m.group(1); nid = "event:" + topic
            g.node(nid, "event_topic", topic, "", rel, i+1, layer="bridge",
                   summary=f"Versioned event topic {topic}.")
            g.edge(fid, nid, "event_refs", ev(i), "event-topic", "likely")

        # --- v2: constant-map / registry / dispatcher evidence ---
        for m in re.finditer(r'["\']?([A-Za-z_][\w-]*)["\']?\s*:\s*["\'](' + DOTTED + r')["\']', line):
            if any(re.search(r'\w*(METHOD|ROUTE|HANDLER|REGISTRY|DISPATCH|RPC)\w*\s*[:=]', lines[j], re.I)
                   for j in range(max(0,i-6), i+1)):
                ctx.setdefault("registry_methods", {})[m.group(2)] = ev(i)
        for m in re.finditer(r'(?:register|handle|route|on)\s*\(\s*["\'](' + DOTTED + r')["\']\s*,', line):
            ctx.setdefault("registry_methods", {})[m.group(1)] = ev(i)
            nid = "rpc:" + m.group(1)
            g.node(nid, "rpc_method", m.group(1), "", rel, i+1, layer="bridge",
                   summary=f"RPC method {m.group(1)} registered in a dispatcher/registry.")
            g.edge(fid, nid, "rpc_handles", ev(i), "registry-dispatch", "certain",
                   resolution_status="dynamic_registry")
            ctx["rpc_handlers"].add(m.group(1))
        # dynamic dispatch call: invoke(var) / invoke(MAP[key]) / invoke(`prefix.${x}`)
        for m in re.finditer(r'(?:invoke|callMethod|rpc|request|dispatch)\s*(?:<[^>]*>)?\(\s*([A-Za-z_][\w.\[\]]*|`[^`]*\$\{[^`]*`)', line):
            arg = m.group(1)
            if re.search(r'\bfunction\s+(invoke|callMethod|rpc|request|dispatch)\b', line): continue
            nid = "unresolved:dynamic:" + rel + ":" + str(i+1)
            g.node(nid, "contract_unresolved", f"dynamic dispatch in {rel}:{i+1}", lang, rel, i+1,
                   layer="bridge", summary=f"Contract dispatched via computed name ({arg[:40]}); handler unresolved, no edge invented.")
            g.edge(fid, nid, "calls_unresolved_contract", ev(i), "dynamic-dispatch", "likely",
                   resolution_status="unresolved")
            ctx.setdefault("dynamic_dispatch", []).append((nid, fid, ev(i), arg[:60]))
        # prefix dispatcher: starts_with("sot.") / startswith("x.")
        for m in re.finditer(r'(?:starts_with|startswith|startsWith)\(\s*["\']([a-z][\w.]*\.)["\']', line):
            ctx.setdefault("prefix_dispatch", []).append((fid, m.group(1), ev(i)))

        # --- v2: Java / Spring ---
        if lang == "java":
            cm = re.search(r'\b(?:class|interface|record)\s+([A-Z][A-Za-z0-9_]*)', line)
            if cm: ctx.setdefault("java_class", {})[rel] = cm.group(1)
            cls = ctx.get("java_class", {}).get(rel, Path(rel).stem)
            for ann, kind in [("RestController","spring_controller"),("Controller","spring_controller"),
                              ("Service","spring_service"),("Repository","spring_repository"),
                              ("Component","spring_bean"),("Entity","spring_entity"),
                              ("Configuration","spring_bean"),("KafkaListener","spring_listener"),
                              ("RabbitListener","spring_listener"),("JmsListener","spring_listener"),
                              ("Scheduled","spring_listener")]:
                if re.search(r'@' + ann + r'\b', line):
                    nid = f"{kind}:{cls}"
                    g.node(nid, kind, cls, "java", rel, i+1, layer="service",
                           start=kind in ("spring_controller","spring_listener"),
                           summary=f"Spring {ann} {cls}.")
                    g.edge(fid, nid, "spring_defines", ev(i), "spring-annotation")
                    if ann in ("KafkaListener","RabbitListener","JmsListener"):
                        tm = re.search(r'(?:topics|queues|destination)\s*=\s*\{?\s*"([^"]+)"', line)
                        if tm:
                            tid = "event:" + tm.group(1)
                            g.node(tid, "event_topic", tm.group(1), "", rel, i+1, layer="bridge",
                                   summary=f"Messaging topic/queue {tm.group(1)} consumed by {cls}.")
                            g.edge(nid, tid, "event_consumes", ev(i), "spring-listener")
            m = re.search(r'@RequestMapping\(\s*"(/?[^"]*)"', line)
            if m: ctx.setdefault("spring_prefix", {})[rel] = m.group(1)
            for m in re.finditer(r'@(Get|Post|Put|Patch|Delete)Mapping\(\s*"([^"]*)"', line):
                prefix = ctx.get("spring_prefix", {}).get(rel, "")
                path = (prefix.rstrip("/") + "/" + m.group(2).lstrip("/")) if prefix else m.group(2)
                if not path.startswith("/"): path = "/" + path
                nid = "http:" + path
                g.node(nid, "http_route", path, "", rel, i+1, layer="bridge",
                       summary=f"Spring {m.group(1).upper()} route {path} on {cls}.")
                g.edge(fid, nid, "http_serves", ev(i), "spring-mapping")
                ctx["http_routes"].add(path)
            # DI: constructor/field injection of *Service/*Repository/*Client types
            for m in re.finditer(r'\b([A-Z][A-Za-z0-9]*(?:Service|Repository|Client|Gateway|Mapper))\s+[a-z][A-Za-z0-9_]*\s*[,);]', line):
                nid = "spring_bean:" + m.group(1)
                g.node(nid, "spring_bean", m.group(1), "java", rel, i+1, layer="service",
                       summary=f"Spring-injected dependency {m.group(1)}.")
                g.edge(fid, nid, "spring_injects", ev(i), "spring-di", "likely")
            for m in re.finditer(r'extends\s+(?:JpaRepository|CrudRepository|PagingAndSortingRepository)\s*<\s*([A-Z][A-Za-z0-9_]*)', line):
                nid = "spring_entity:" + m.group(1)
                g.node(nid, "spring_entity", m.group(1), "java", rel, i+1, layer="data",
                       summary=f"JPA entity {m.group(1)} accessed via Spring Data repository.")
                g.edge(fid, nid, "spring_repository_for", ev(i), "spring-data", "likely",
                       attrs={"db_tier": "likely", "mapping_rule": "JpaRepository<Entity>"})
            if re.search(r'\b(RestTemplate|WebClient|FeignClient)\b', line):
                nid = "external:http-client:" + cls
                g.node(nid, "external", "HTTP client in " + cls, "java", rel, i+1, layer="external", end=True,
                       summary=f"Outbound HTTP client used by {cls}.")
                g.edge(fid, nid, "http_calls_external", ev(i), "spring-http-client", "likely")
            if "SpringApplication.run" in line:
                g.nodes[fid]["start"] = not is_test; g.nodes[fid]["layer"] = "start"
                ctx["starts"].append((fid, ev(i), "Spring Boot SpringApplication.run"))

        # --- v2: Angular ---
        if lang in ("typescript", "javascript"):
            if "@Component" in line or "@Injectable" in line or "@NgModule" in line:
                kind = "angular_component" if "@Component" in line else \
                       "angular_service" if "@Injectable" in line else "angular_module"
                sel = re.search(r'selector\s*:\s*["\']([^"\']+)', line)
                name = sel.group(1) if sel else Path(rel).stem
                nid = f"{kind}:{name}"
                g.node(nid, kind, name, lang, rel, i+1,
                       layer="ui" if kind=="angular_component" else "service",
                       summary=f"Angular {kind.split('_')[1]} {name}.")
                g.edge(fid, nid, "angular_defines", ev(i), "angular-decorator")
            for m in re.finditer(r'path\s*:\s*["\']([^"\']*)["\']\s*,\s*component\s*:\s*([A-Z][A-Za-z0-9_]*)', line):
                nid = "angular_route:/" + m.group(1).lstrip("/")
                g.node(nid, "angular_route", "/" + m.group(1).lstrip("/"), lang, rel, i+1, layer="ui",
                       start=True, summary=f"Angular route /{m.group(1).lstrip('/')} -> {m.group(2)}.")
                g.edge(fid, nid, "angular_routes_to", ev(i), "angular-router")
                cid = "angular_component:" + m.group(2)
                g.node(cid, "angular_component", m.group(2), lang, rel, i+1, layer="ui",
                       summary=f"Angular component {m.group(2)}.")
                g.edge(nid, cid, "angular_renders", ev(i), "angular-router")
            if "RouterModule.forRoot" in line or "provideRouter" in line:
                g.nodes[fid]["start"] = g.nodes[fid]["start"] or not is_test
                ctx["starts"].append((fid, ev(i), "Angular router bootstrap"))
            for m in re.finditer(r'constructor\s*\([^)]*?([A-Z][A-Za-z0-9]*Service)\b', line):
                nid = "angular_service:" + m.group(1)
                g.node(nid, "angular_service", m.group(1), lang, rel, i+1, layer="service",
                       summary=f"Angular-injected service {m.group(1)}.")
                g.edge(fid, nid, "angular_injects", ev(i), "angular-di", "likely")
            for m in re.finditer(r'this\.http\.(get|post|put|patch|delete)(?:<[^>]*>)?\(\s*["\'`]([^"\'`]+)', line):
                url = m.group(2)
                if url.startswith("http"):
                    host = re.sub(r"https?://", "", url).split("/")[0]
                    nid = "external:" + host
                    g.node(nid, "external", host, "", rel, i+1, layer="external", end=True,
                           summary=f"External HTTP host {host} called via Angular HttpClient.")
                    g.edge(fid, nid, "http_calls_external", ev(i), "angular-http")
                elif url.startswith("/"):
                    nid = "http:" + url.split("?")[0]
                    g.node(nid, "http_route", url.split("?")[0], "", rel, i+1, layer="bridge",
                           summary=f"HTTP route {url.split('?')[0]} called via Angular HttpClient.")
                    g.edge(fid, nid, "http_calls", ev(i), "angular-http", "likely")
                    ctx["http_callers"].add(url.split("?")[0])

        # --- v2: Pulumi + CDK ---
        if re.search(r'@pulumi/|from\s+pulumi|import\s+pulumi', line):
            ctx.setdefault("pulumi_files", set()).add(rel)
        if re.search(r'aws-cdk-lib|from\s+aws_cdk|import\s+aws_cdk|constructs', line):
            ctx.setdefault("cdk_files", set()).add(rel)
        for m in re.finditer(r'new\s+([a-z][\w]*(?:\.[A-Za-z][A-Za-z0-9]*)+)\(\s*["\']([^"\']+)["\']', line):
            if rel in ctx.get("pulumi_files", set()) or "pulumi" in text[:2000].lower():
                nid = f"pulumi_resource:{m.group(1)}:{m.group(2)}"
                g.node(nid, "pulumi_resource", f"{m.group(1)} {m.group(2)}", lang, rel, i+1,
                       layer="deployment", end=True, summary=f"Pulumi resource {m.group(1)} named {m.group(2)} (end/leaf).")
                g.edge(fid, nid, "pulumi_defines", ev(i), "pulumi")
        for m in re.finditer(r'new\s+([A-Z][A-Za-z0-9_]*)\(\s*this\s*,\s*["\']([^"\']+)["\']', line):
            if rel in ctx.get("cdk_files", set()) or "cdk" in text[:2000].lower():
                nid = f"cdk_construct:{m.group(1)}:{m.group(2)}"
                g.node(nid, "cdk_construct", f"{m.group(1)} {m.group(2)}", lang, rel, i+1,
                       layer="deployment", end=True, summary=f"CDK construct {m.group(1)} id {m.group(2)} (end/leaf).")
                g.edge(fid, nid, "cdk_defines", ev(i), "cdk")
        for m in re.finditer(r'(?:export\s+const|pulumi\.export)\s*\(?\s*["\']?([A-Za-z_][\w]*)', line):
            if rel in ctx.get("pulumi_files", set()):
                nid = "pulumi_output:" + m.group(1)
                g.node(nid, "pulumi_output", m.group(1), lang, rel, i+1, layer="deployment", end=True,
                       summary=f"Pulumi stack output {m.group(1)} (end/leaf).")
                g.edge(fid, nid, "pulumi_exports", ev(i), "pulumi")
        if "CfnOutput" in line:
            m = re.search(r'CfnOutput\(\s*this\s*,\s*["\']([^"\']+)', line)
            if m:
                nid = "cdk_output:" + m.group(1)
                g.node(nid, "cdk_output", m.group(1), lang, rel, i+1, layer="deployment", end=True,
                       summary=f"CDK output {m.group(1)} (end/leaf).")
                g.edge(fid, nid, "cdk_exports", ev(i), "cdk")

        # --- imports (intra-project, resolved later) ---
        if lang in ("typescript", "javascript"):
            for m in re.finditer(r'(?:from|require\()\s*["\'](\.[^"\']+)["\']', line):
                ctx["imports"].append((fid, rel, m.group(1), ev(i), "ts-import"))
        if lang == "python":
            for m in re.finditer(r'^\s*(?:from|import)\s+([a-zA-Z_][\w\.]*)', line):
                ctx["imports"].append((fid, rel, "py:" + m.group(1), ev(i), "python-import"))
        if lang == "rust":
            for m in re.finditer(r'^\s*(?:pub\s+)?mod\s+([a-z_][a-z0-9_]*)\s*;', line):
                ctx["imports"].append((fid, rel, "rsmod:" + m.group(1), ev(i), "rust-mod"))
        if lang == "go":
            for m in re.finditer(r'^\s*(?:\w+\s+)?"([\w\.\-/]+)"\s*$', line):
                ctx["imports"].append((fid, rel, "go:" + m.group(1), ev(i), "go-import"))

def resolve_imports(g, ctx, file_set):
    for fid, rel, target, evidence, ext in ctx["imports"]:
        resolved = None
        base = Path(rel).parent
        if target.startswith("."):
            cand = os.path.normpath(str(base / target))
            for suffix in ("", ".ts", ".tsx", ".js", ".jsx", ".mjs", "/index.ts", "/index.tsx", "/index.js"):
                if cand + suffix in file_set: resolved = cand + suffix; break
        elif target.startswith("py:"):
            mod = target[3:].replace(".", "/")
            for cand in (mod + ".py", mod + "/__init__.py"):
                # match by suffix anywhere in tree
                hits = [f for f in file_set if f.endswith("/" + cand) or f == cand]
                if hits: resolved = sorted(hits)[0]; break
        elif target.startswith("rsmod:"):
            name = target[6:]
            for cand in (str(base / (name + ".rs")), str(base / name / "mod.rs")):
                if cand in file_set: resolved = cand; break
        elif target.startswith("go:"):
            mod = target[3:]
            if ctx.get("go_module") and mod.startswith(ctx["go_module"]):
                sub = mod[len(ctx["go_module"]):].strip("/")
                hits = [f for f in file_set if f.startswith(sub + "/") and f.endswith(".go")] if sub else []
                if hits: resolved = sorted(hits)[0]
        if resolved and resolved != rel:
            g.edge(fid, "file:" + resolved, "imports", evidence, ext)

def extract_manifests(g, root, files, ctx):
    stack = []
    for rel, p in files:
        name = Path(rel).name
        text = read_text(p) or ""
        fid = "file:" + rel
        if name == "package.json" and "/" not in rel:
            try: pkg = json.loads(text)
            except Exception: pkg = {}
            deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
            for fw, label in [("electron", "Electron"), ("react", "React"),
                              ("@angular/core", "Angular"), ("vue", "Vue"),
                              ("express", "Express"), ("next", "Next.js")]:
                if fw in deps: stack.append(label)
            stack.append("Node/TypeScript" if "typescript" in deps else "Node/JavaScript")
            g.node(fid, "manifest", rel, "json", rel, 1, layer="deployment",
                   summary=f"package.json; main={pkg.get('main','?')}; scripts={', '.join(list(pkg.get('scripts',{}))[:8])}.")
            if pkg.get("main"):
                nid = "external:entry:" + pkg["main"]
                g.node(nid, "external", pkg["main"], "", rel, 1, layer="start", start=True,
                       summary="Declared package entry (built output).")
                g.edge(fid, nid, "declares_entry", f"{rel}:1", "package-json")
        elif name == "Cargo.toml":
            stack.append("Rust/Cargo")
            g.node(fid, "manifest", rel, "toml", rel, 1, layer="deployment",
                   summary="Cargo manifest for the Rust crate(s).")
        elif name == "go.mod":
            stack.append("Go")
            m = re.search(r"^module\s+(\S+)", text, re.M)
            if m: ctx["go_module"] = m.group(1)
            g.node(fid, "manifest", rel, "go", rel, 1, layer="deployment",
                   summary=f"Go module {ctx.get('go_module','?')}.")
        elif name in ("pyproject.toml", "requirements.txt"):
            stack.append("Python")
            g.node(fid, "manifest", rel, "", rel, 1, layer="deployment",
                   summary="Python project/dependency manifest.")
        elif name in ("pom.xml", "build.gradle"):
            stack.append("Java")
            g.node(fid, "manifest", rel, "", rel, 1, layer="deployment",
                   summary="Java build manifest.")
        elif name == "CMakeLists.txt":
            stack.append("C/C++/CMake")
            g.node(fid, "manifest", rel, "", rel, 1, layer="deployment",
                   summary="CMake build definition.")
        elif name.startswith("Dockerfile"):
            g.node(fid, "manifest", rel, "docker", rel, 1, layer="deployment",
                   summary="Container image definition.")
            for i, line in enumerate(text.splitlines()):
                m = re.match(r"\s*(?:CMD|ENTRYPOINT)\s+(.+)", line)
                if m:
                    nid = "external:container-cmd:" + rel
                    g.node(nid, "external", m.group(1)[:80], "", rel, i+1, layer="start", start=True,
                           summary="Container start command.")
                    g.edge(fid, nid, "container_starts", f"{rel}:{i+1}", "dockerfile")
                m = re.match(r"\s*EXPOSE\s+(\d+)", line)
                if m:
                    nid = "port:" + m.group(1)
                    g.node(nid, "port", "port " + m.group(1), "", rel, i+1, layer="deployment", end=True,
                           summary=f"Exposed container port {m.group(1)}.")
                    g.edge(fid, nid, "exposes_port", f"{rel}:{i+1}", "dockerfile")
        elif name.startswith("docker-compose"):
            stack.append("Docker Compose")
            g.node(fid, "manifest", rel, "yaml", rel, 1, layer="deployment",
                   summary="Docker Compose service topology.")
            extract_compose(g, rel, text)
        elif name == "index.html":
            g.node(fid, "file", rel, "html", rel, 1, layer="ui", start=True,
                   summary="HTML entry page; loads the renderer bundle.")
            for m in re.finditer(r'src="([^"]+)"', text):
                ctx["imports"].append((fid, rel, "." + m.group(1) if m.group(1).startswith("/") else m.group(1),
                                       f"{rel}:1", "html-script"))
    return sorted(set(stack))

def extract_compose(g, rel, text):
    lines = text.splitlines()
    in_services = False; service = None; svc_indent = None
    for i, line in enumerate(lines):
        if re.match(r"^services:\s*$", line): in_services = True; continue
        if in_services and re.match(r"^[A-Za-z]", line): in_services = False; service = None
        if not in_services: continue
        m = re.match(r"^(\s{2})([A-Za-z0-9_.-]+):\s*$", line)
        if m:
            service = m.group(2); svc_indent = 2
            nid = "service:" + service
            g.node(nid, "docker_service", service, "", rel, i+1, layer="deployment", start=True,
                   summary=f"Docker Compose service {service}.")
            g.edge("file:" + rel, nid, "defines_service", f"{rel}:{i+1}", "compose")
            continue
        if service:
            m = re.search(r'-\s*["\']?(\d+):(\d+)', line)
            if m and ("ports" in "".join(lines[max(0,i-3):i+1])):
                nid = "port:" + m.group(1)
                g.node(nid, "port", "port " + m.group(1), "", rel, i+1, layer="deployment", end=True,
                       summary=f"Published host port {m.group(1)} -> container {m.group(2)}.")
                g.edge("service:" + service, nid, "publishes_port", f"{rel}:{i+1}", "compose")
            m = re.match(r"^\s+image:\s*(\S+)", line)
            if m:
                nid = "external:image:" + m.group(1)[:60]
                g.node(nid, "external", "image " + m.group(1)[:60], "", rel, i+1,
                       layer="deployment", end=True, summary="Container image used by service.")
                g.edge("service:" + service, nid, "uses_image", f"{rel}:{i+1}", "compose")

# ---------- IaC adapters (Terraform / Ansible / K8s / Helm / CloudFormation) ----------
def _block_spans(lines):
    """Yield (kind, labels, start_idx, end_idx) for HCL top-level blocks."""
    spans = []
    for i, line in enumerate(lines):
        m = re.match(r'^(resource|data|module|variable|output|provider|terraform|locals)\b'
                     r'(?:\s+"([^"]+)")?(?:\s+"([^"]+)")?\s*\{', line)
        if not m: continue
        depth = 0; end = len(lines) - 1
        for j in range(i, len(lines)):
            depth += lines[j].count("{") - lines[j].count("}")
            if j > i and depth <= 0: end = j; break
        spans.append((m.group(1), m.group(2), m.group(3), i, end))
    return spans

def extract_terraform(g, rel, text, ctx):
    fid = "file:" + rel
    lines = text.splitlines()
    is_root = "/" not in rel or rel.count("/") <= 1
    g.node(fid, "file", rel, "terraform", rel, 1, layer="deployment", start=is_root,
           summary="Terraform/OpenTofu configuration" + (" (root module)." if is_root else "."))
    spans = _block_spans(lines)
    block_node = {}
    for kind, a, b, i, end in spans:
        if kind == "resource":
            nid = f"tf_resource:{a}.{b}"
            g.node(nid, "tf_resource", f"{a}.{b}", "terraform", rel, i+1, layer="deployment", end=True,
                   summary=f"Managed Terraform resource {a}.{b} (end/leaf: real infrastructure).")
            g.edge(fid, nid, "tf_defines", f"{rel}:{i+1}", "terraform")
        elif kind == "data":
            nid = f"tf_data:{a}.{b}"
            g.node(nid, "tf_data", f"{a}.{b}", "terraform", rel, i+1, layer="deployment",
                   summary=f"Terraform data source {a}.{b} (reads existing infrastructure).")
            g.edge(fid, nid, "tf_defines", f"{rel}:{i+1}", "terraform")
        elif kind == "module":
            nid = f"tf_module:{a}"
            g.node(nid, "tf_module", a, "terraform", rel, i+1, layer="deployment",
                   summary=f"Terraform module call {a}.")
            g.edge(fid, nid, "tf_calls_module", f"{rel}:{i+1}", "terraform")
            for j in range(i, end+1):
                m = re.search(r'^\s*source\s*=\s*"([^"]+)"', lines[j])
                if m:
                    sid = "external:tf-source:" + m.group(1)
                    g.node(sid, "external", m.group(1), "", rel, j+1, layer="deployment",
                           end=not m.group(1).startswith("."),
                           summary=f"Module source {m.group(1)}.")
                    g.edge(nid, sid, "tf_module_source", f"{rel}:{j+1}", "terraform")
        elif kind == "variable":
            nid = f"tf_variable:{a}"
            sensitive = any("sensitive" in lines[j] and "true" in lines[j] for j in range(i, end+1))
            g.node(nid, "tf_variable", a, "terraform", rel, i+1, layer="deployment",
                   summary=f"Terraform input variable {a}" + (" (sensitive; name only)." if sensitive else "."))
            g.edge(fid, nid, "tf_defines", f"{rel}:{i+1}", "terraform")
        elif kind == "output":
            nid = f"tf_output:{a}"
            g.node(nid, "tf_output", a, "terraform", rel, i+1, layer="deployment", end=True,
                   summary=f"Terraform output {a} (end/leaf: value handed to consumers).")
            g.edge(fid, nid, "tf_defines", f"{rel}:{i+1}", "terraform")
        elif kind == "provider":
            alias = None
            for j in range(i, end+1):
                m = re.search(r'alias\s*=\s*"([^"]+)"', lines[j])
                if m: alias = m.group(1)
            name = a + ("." + alias if alias else "")
            nid = f"tf_provider:{name}"
            g.node(nid, "tf_provider", name, "terraform", rel, i+1, layer="deployment",
                   summary=f"Terraform provider {name}.")
            g.edge(fid, nid, "tf_defines", f"{rel}:{i+1}", "terraform")
        elif kind == "terraform":
            for j in range(i, end+1):
                m = re.search(r'backend\s+"([^"]+)"', lines[j])
                if m:
                    nid = f"tf_backend:{m.group(1)}"
                    g.node(nid, "tf_backend", "backend " + m.group(1), "terraform", rel, j+1,
                           layer="deployment", start=True, end=True,
                           summary=f"Terraform state backend {m.group(1)} (state contents never parsed).")
                    g.edge(fid, nid, "tf_uses_backend", f"{rel}:{j+1}", "terraform")
            nid = fid
        elif kind == "locals":
            nid = fid
            for j in range(i+1, end):
                m = re.match(r'\s{2}([a-zA-Z_][\w-]*)\s*=', lines[j])
                if m:
                    lid = f"tf_local:{m.group(1)}"
                    g.node(lid, "tf_local", m.group(1), "terraform", rel, j+1, layer="deployment",
                           summary=f"Terraform local value {m.group(1)}.")
                    g.edge(fid, lid, "tf_defines", f"{rel}:{j+1}", "terraform")
        else:
            nid = fid
        block_node[(i, end)] = nid
    def owner(idx):
        best = fid
        for (i, end), nid in block_node.items():
            if i <= idx <= end: best = nid
        return best
    for i, line in enumerate(lines):
        own = owner(i)
        for m in re.finditer(r'\bvar\.([a-zA-Z_][\w-]*)', line):
            nid = f"tf_variable:{m.group(1)}"
            g.node(nid, "tf_variable", m.group(1), "terraform", rel, i+1, layer="deployment",
                   summary=f"Terraform input variable {m.group(1)}.")
            g.edge(own, nid, "tf_refs_var", f"{rel}:{i+1}", "terraform-ref")
        for m in re.finditer(r'\blocal\.([a-zA-Z_][\w-]*)', line):
            nid = f"tf_local:{m.group(1)}"
            g.node(nid, "tf_local", m.group(1), "terraform", rel, i+1, layer="deployment",
                   summary=f"Terraform local value {m.group(1)}.")
            g.edge(own, nid, "tf_refs_local", f"{rel}:{i+1}", "terraform-ref")
        for m in re.finditer(r'\bmodule\.([a-zA-Z_][\w-]*)\.([a-zA-Z_][\w-]*)', line):
            nid = f"tf_module:{m.group(1)}"
            g.node(nid, "tf_module", m.group(1), "terraform", rel, i+1, layer="deployment",
                   summary=f"Terraform module call {m.group(1)}.")
            g.edge(own, nid, "tf_refs_module_output", f"{rel}:{i+1}", "terraform-ref")
        for m in re.finditer(r'\bdata\.([a-z][a-z0-9_]*)\.([a-zA-Z_][\w-]*)', line):
            nid = f"tf_data:{m.group(1)}.{m.group(2)}"
            g.node(nid, "tf_data", f"{m.group(1)}.{m.group(2)}", "terraform", rel, i+1, layer="deployment",
                   summary=f"Terraform data source {m.group(1)}.{m.group(2)}.")
            g.edge(own, nid, "tf_refs_data", f"{rel}:{i+1}", "terraform-ref")
        # resource attribute refs: aws_instance.web.id (type contains underscore)
        for m in re.finditer(r'\b([a-z][a-z0-9]*_[a-z0-9_]+)\.([a-zA-Z_][\w-]*)\.', line):
            if m.group(1) in ("var", "local", "module", "data", "each", "count", "path", "terraform"): continue
            nid = f"tf_resource:{m.group(1)}.{m.group(2)}"
            g.node(nid, "tf_resource", f"{m.group(1)}.{m.group(2)}", "terraform", rel, i+1,
                   layer="deployment", end=True,
                   summary=f"Managed Terraform resource {m.group(1)}.{m.group(2)}.")
            g.edge(own, nid, "tf_refs_resource", f"{rel}:{i+1}", "terraform-ref", "likely")
        m = re.search(r'depends_on\s*=\s*\[([^\]]*)\]', line)
        if m:
            for r in re.finditer(r'([a-z][a-z0-9_]*)\.([a-zA-Z_][\w-]*)', m.group(1)):
                nid = f"tf_resource:{r.group(1)}.{r.group(2)}"
                g.node(nid, "tf_resource", f"{r.group(1)}.{r.group(2)}", "terraform", rel, i+1,
                       layer="deployment", end=True, summary="Terraform resource (depends_on target).")
                g.edge(own, nid, "tf_depends_on", f"{rel}:{i+1}", "terraform")
        m = re.search(r'^\s*provider\s*=\s*([a-z][\w]*(?:\.[\w-]+)?)', line)
        if m and own != fid:
            nid = f"tf_provider:{m.group(1)}"
            g.node(nid, "tf_provider", m.group(1), "terraform", rel, i+1, layer="deployment",
                   summary=f"Terraform provider {m.group(1)}.")
            g.edge(own, nid, "tf_uses_provider", f"{rel}:{i+1}", "terraform")

ANSIBLE_MODULES = {"copy","template","service","systemd","package","apt","yum","dnf","file","user",
  "group","command","shell","git","docker_container","uri","lineinfile","replace","debug","set_fact",
  "include_tasks","import_tasks","include_role","import_role","include_vars","stat","wait_for"}

def extract_ansible(g, rel, text, ctx):
    fid = "file:" + rel
    lines = text.splitlines()
    low = rel.lower()
    is_playbook = bool(re.search(r'^\s*(?:-\s+)?(?:hosts|import_playbook)\s*:', text, re.M)) or "playbook" in low
    role_m = re.search(r'roles/([^/]+)/', rel)
    g.node(fid, "ansible_playbook" if is_playbook else "file", rel, "ansible", rel, 1,
           layer="deployment", start=is_playbook,
           summary=("Ansible playbook (START: run entrypoint)." if is_playbook else "Ansible YAML file."))
    if role_m:
        rid = "ansible_role:" + role_m.group(1)
        g.node(rid, "ansible_role", role_m.group(1), "ansible", rel, 1, layer="deployment",
               summary=f"Ansible role {role_m.group(1)}.")
        g.edge(rid, fid, "contains", f"{rel}:1", "ansible-role")
    section = "handlers" if "/handlers/" in rel else "tasks" if "/tasks/" in rel else None
    current_task = None
    for i, line in enumerate(lines):
        m = re.match(r'^(\s*)-?\s*(tasks|handlers|pre_tasks|post_tasks|roles|vars|collections)\s*:', line)
        if m and len(m.group(1)) <= 4: section = m.group(2); current_task = None
        m = re.search(r'^\s*hosts\s*:\s*["\']?([A-Za-z0-9_.,: -]+)', line)
        if m and is_playbook:
            for grp in re.split(r'[,:]', m.group(1)):
                grp = grp.strip().strip('"\'')
                if not grp or grp in ("all", "localhost"): continue
                nid = "ansible_group:" + grp
                g.node(nid, "ansible_group", grp, "ansible", rel, i+1, layer="deployment", end=True,
                       summary=f"Ansible inventory group {grp} (target hosts, end/leaf).")
                g.edge(fid, nid, "ansible_targets", f"{rel}:{i+1}", "ansible")
        m = re.match(r'^\s*-\s+name\s*:\s*(.+)$', line)
        if m and section in ("tasks", "handlers", "pre_tasks", "post_tasks"):
            name = m.group(1).strip().strip('"\'')
            kind = "ansible_handler" if section == "handlers" else "ansible_task"
            nid = f"{kind}:{name}"
            g.node(nid, kind, name, "ansible", rel, i+1, layer="deployment",
                   summary=f"Ansible {'handler' if kind=='ansible_handler' else 'task'}: {name}.")
            g.edge(fid, nid, "ansible_defines", f"{rel}:{i+1}", "ansible")
            if role_m: g.edge("ansible_role:" + role_m.group(1), nid, "ansible_defines", f"{rel}:{i+1}", "ansible-role")
            current_task = nid; continue
        m = re.match(r'^\s*-\s+(?:role\s*:\s*)?([a-zA-Z0-9_.-]+)\s*$', line)
        if m and section == "roles":
            nid = "ansible_role:" + m.group(1)
            g.node(nid, "ansible_role", m.group(1), "ansible", rel, i+1, layer="deployment",
                   summary=f"Ansible role {m.group(1)}.")
            g.edge(fid, nid, "ansible_uses_role", f"{rel}:{i+1}", "ansible")
        m = re.search(r'notify\s*:\s*(.+)$', line)
        if m and current_task:
            names = [m.group(1).strip().strip('"\'[]')] if not m.group(1).strip().startswith("[") else \
                    [x.strip().strip('"\'') for x in m.group(1).strip("[]").split(",")]
            for name in names:
                if not name: continue
                nid = "ansible_handler:" + name
                g.node(nid, "ansible_handler", name, "ansible", rel, i+1, layer="deployment",
                       summary=f"Ansible handler: {name}.")
                g.edge(current_task, nid, "ansible_notifies", f"{rel}:{i+1}", "ansible")
        m = re.search(r'(include_tasks|import_tasks|include_role|import_role|import_playbook)\s*:\s*(?:name\s*:\s*)?["\']?([A-Za-z0-9_./-]+)', line)
        if m:
            if m.group(1) == "import_playbook":
                target = m.group(2)
                base = rel.rsplit("/", 1)[0] + "/" if "/" in rel else ""
                trel = target if "/" in target else base + target
                nid = "file:" + trel
                g.node(nid, "ansible_playbook", trel, "ansible", trel, 1, layer="deployment",
                       start=True, summary="Ansible playbook (START: run entrypoint).")
                g.edge(fid, nid, "ansible_imports", f"{rel}:{i+1}", "ansible")
            else:
                nid = "external:ansible-include:" + m.group(2)
                g.node(nid, "external", m.group(2), "", rel, i+1, layer="deployment",
                       summary=f"Ansible {m.group(1)} target {m.group(2)}.")
                g.edge(current_task or fid, nid, "ansible_includes", f"{rel}:{i+1}", "ansible")
        m = re.match(r'^(\s*)vars_files\s*:', line)
        if m: section = "vars_files"
        elif section == "vars_files":
            m2 = re.match(r'^\s*-\s*["\']?([A-Za-z0-9_./{}-]+)', line)
            if m2 and "{{" not in m2.group(1):
                nid = "external:ansible-vars-file:" + m2.group(1)
                g.node(nid, "external", m2.group(1), "", rel, i+1, layer="deployment",
                       summary=f"Ansible vars_files {m2.group(1)} (names only).")
                g.edge(fid, nid, "ansible_includes", f"{rel}:{i+1}", "ansible")
            elif re.match(r'^\s*[a-z_]+\s*:', line): section = None
        # module use inside a task -> managed thing (end/leaf)
        m = re.match(r'^(\s{4,})([a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){1,3}|[a-z][a-z0-9_]*)\s*:\s*$', line)
        if m and current_task:
            mod = m.group(2).split(".")[-1]
            is_fqcn = "." in m.group(2)
            if is_fqcn or mod in ANSIBLE_MODULES:
                nid = "external:ansible-module:" + m.group(2)
                g.node(nid, "external", "ansible module " + m.group(2), "", rel, i+1,
                       layer="deployment", end=True,
                       summary=f"Ansible module {m.group(2)} manages target state (end/leaf).")
                g.edge(current_task, nid, "ansible_manages_via", f"{rel}:{i+1}", "ansible", "likely")
    # vars files: top-level NAMES only
    if any(s in low for s in ("group_vars", "host_vars", "/defaults/", "/vars/")):
        for i, line in enumerate(lines):
            m = re.match(r'^([a-zA-Z_][\w]*)\s*:', line)
            if m:
                nid = "ansible_var:" + m.group(1)
                g.node(nid, "ansible_var", m.group(1), "ansible", rel, i+1, layer="deployment",
                       end=True, summary=f"Ansible variable {m.group(1)} (name only, value never emitted).")
                g.edge(fid, nid, "ansible_defines_var", f"{rel}:{i+1}", "ansible")

def extract_inventory(g, rel, text):
    fid = "file:" + rel
    g.node(fid, "ansible_inventory", rel, "ansible", rel, 1, layer="deployment", start=True,
           summary="Ansible inventory (START: defines target hosts/groups).")
    group = None
    for i, line in enumerate(text.splitlines()):
        m = re.match(r'^\[([A-Za-z0-9_.-]+)(?::children|:vars)?\]', line.strip())
        if m:
            group = m.group(1)
            nid = "ansible_group:" + group
            g.node(nid, "ansible_group", group, "ansible", rel, i+1, layer="deployment", end=True,
                   summary=f"Ansible inventory group {group}.")
            g.edge(fid, nid, "ansible_defines_group", f"{rel}:{i+1}", "ansible-inventory")
            continue
        m = re.match(r'^([A-Za-z0-9_.-]+)\s', line.strip()) or re.match(r'^([A-Za-z0-9_.-]+)$', line.strip())
        if m and group and not line.strip().startswith("#"):
            host = m.group(1)
            nid = "ansible_host:" + host
            g.node(nid, "ansible_host", host, "ansible", rel, i+1, layer="deployment", end=True,
                   summary=f"Ansible target host {host} (end/leaf).")
            g.edge("ansible_group:" + group, nid, "ansible_contains_host", f"{rel}:{i+1}", "ansible-inventory")

def extract_k8s(g, rel, text):
    if "apiVersion:" not in text or "kind:" not in text: return False
    fid = "file:" + rel
    docs = re.split(r'^---\s*$', text, flags=re.M)
    for doc in docs:
        km = re.search(r'^kind:\s*(\S+)', doc, re.M)
        nm = re.search(r'^\s{2}name:\s*(\S+)', doc, re.M)
        if not km: continue
        kind = km.group(1); name = nm.group(1) if nm else "(unnamed)"
        nid = f"k8s_resource:{kind}/{name}"
        ln = text[:text.find(doc)].count("\n") + 1 if doc in text else 1
        g.node(fid, "file", rel, "yaml", rel, 1, layer="deployment",
               summary="Kubernetes/Helm manifest file.")
        g.node(nid, "k8s_resource", f"{kind}/{name}", "yaml", rel, ln, layer="deployment",
               start=kind in ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"),
               end=kind in ("Service", "Ingress", "PersistentVolumeClaim", "ConfigMap", "Secret"),
               summary=f"Kubernetes {kind} {name}.")
        g.edge(fid, nid, "k8s_defines", f"{rel}:{ln}", "kubernetes")
        for m in re.finditer(r'image:\s*(\S+)', doc):
            iid = "external:image:" + m.group(1)[:60]
            g.node(iid, "external", "image " + m.group(1)[:60], "", rel, ln, layer="deployment",
                   end=True, summary="Container image run by this workload.")
            g.edge(nid, iid, "uses_image", f"{rel}:{ln}", "kubernetes")
        for m in re.finditer(r'containerPort:\s*(\d+)', doc):
            pid = "port:" + m.group(1)
            g.node(pid, "port", "port " + m.group(1), "", rel, ln, layer="deployment", end=True,
                   summary=f"Container port {m.group(1)}.")
            g.edge(nid, pid, "exposes_port", f"{rel}:{ln}", "kubernetes")
        for m in re.finditer(r'-\s+name:\s*([A-Z][A-Z0-9_]*)\s*$', doc, re.M):
            eid = "env:" + m.group(1)
            g.node(eid, "env_var", m.group(1), "", rel, ln, layer="external", end=True,
                   summary=f"Environment variable {m.group(1)} (name only).")
            g.edge(nid, eid, "reads_env", f"{rel}:{ln}", "kubernetes")
    return True

def extract_cloudformation(g, rel, text):
    if "AWSTemplateFormatVersion" not in text and not re.search(r'^\s*Type:\s*AWS::', text, re.M):
        return False
    fid = "file:" + rel
    g.node(fid, "file", rel, "yaml", rel, 1, layer="deployment", start=True,
           summary="CloudFormation template (START: stack definition).")
    section = None; current = None
    for i, line in enumerate(text.splitlines()):
        m = re.match(r'^(Resources|Parameters|Outputs|Mappings|Conditions):', line)
        if m: section = m.group(1); current = None; continue
        m = re.match(r'^  ([A-Za-z][A-Za-z0-9]*):\s*$', line)
        if m and section in ("Resources", "Parameters", "Outputs"):
            kind = {"Resources": "cfn_resource", "Parameters": "cfn_parameter",
                    "Outputs": "cfn_output"}[section]
            current = f"{kind}:{m.group(1)}"
            g.node(current, kind, m.group(1), "yaml", rel, i+1, layer="deployment",
                   end=section in ("Resources", "Outputs"),
                   summary=f"CloudFormation {section[:-1].lower()} {m.group(1)}.")
            g.edge(fid, current, "cfn_defines", f"{rel}:{i+1}", "cloudformation")
            continue
        if current:
            for m in re.finditer(r'(?:Ref:\s*|!Ref\s+)([A-Za-z][A-Za-z0-9]*)', line):
                for kind in ("cfn_resource", "cfn_parameter"):
                    tid = f"{kind}:{m.group(1)}"
                    if tid in g.nodes:
                        g.edge(current, tid, "cfn_refs", f"{rel}:{i+1}", "cloudformation")
            m = re.search(r'DependsOn:\s*\[?([A-Za-z][A-Za-z0-9]*)', line)
            if m:
                tid = "cfn_resource:" + m.group(1)
                g.node(tid, "cfn_resource", m.group(1), "yaml", rel, i+1, layer="deployment",
                       end=True, summary=f"CloudFormation resource {m.group(1)}.")
                g.edge(current, tid, "cfn_depends_on", f"{rel}:{i+1}", "cloudformation")
            m = re.search(r'^\s+Type:\s*(AWS::\S+)', line)
            if m:
                g.nodes[current]["summary"] += f" Type {m.group(1)}."
    return True

def extract_iac(g, root, files, ctx):
    stack = []
    for rel, p in files:
        name = Path(rel).name
        if name.endswith(".tfstate"):
            nid = "tf_backend:statefile"
            g.node(nid, "tf_backend", "terraform state file (contents not parsed)", "terraform",
                   rel, 1, layer="deployment", end=True,
                   summary="Terraform state present; values are never read or emitted.")
            continue
        if name.endswith(".tfvars"):
            text = read_text(p) or ""
            fid = "file:" + rel
            g.node(fid, "file", rel, "terraform", rel, 1, layer="deployment",
                   summary="Terraform variable values file (names only, values never emitted).")
            for i, line in enumerate(text.splitlines()):
                m = re.match(r'^([a-zA-Z_][\w-]*)\s*=', line)
                if m:
                    nid = f"tf_variable:{m.group(1)}"
                    g.node(nid, "tf_variable", m.group(1), "terraform", rel, i+1, layer="deployment",
                           summary=f"Terraform input variable {m.group(1)} (value in tfvars, not emitted).")
                    g.edge(fid, nid, "tf_sets_var", f"{rel}:{i+1}", "terraform-tfvars")
            continue
        text = read_text(p)
        if text is None: continue
        if name.endswith(".tf"):
            stack.append("Terraform/OpenTofu"); extract_terraform(g, rel, text, ctx)
        elif name == "ansible.cfg":
            g.node("file:" + rel, "manifest", rel, "ansible", rel, 1, layer="deployment",
                   summary="Ansible configuration.")
            stack.append("Ansible")
        elif name in ("hosts", "inventory") or "inventory" in rel and p.suffix in ("", ".ini"):
            stack.append("Ansible"); extract_inventory(g, rel, text)
        elif p.suffix in (".yaml", ".yml"):
            if name == "Chart.yaml":
                stack.append("Helm")
                m = re.search(r'^name:\s*(\S+)', text, re.M)
                nid = "helm_chart:" + (m.group(1) if m else rel)
                g.node(nid, "helm_chart", m.group(1) if m else rel, "yaml", rel, 1,
                       layer="deployment", start=True, summary="Helm chart (START: deployable unit).")
                g.edge("file:" + rel, nid, "helm_defines", f"{rel}:1", "helm")
                g.node("file:" + rel, "file", rel, "yaml", rel, 1, layer="deployment",
                       summary="Helm Chart.yaml.")
            elif extract_cloudformation(g, rel, text):
                stack.append("CloudFormation")
            elif extract_k8s(g, rel, text):
                stack.append("Kubernetes")
            elif (re.search(r'^\s*(?:-\s+)?(?:hosts|import_playbook)\s*:', text, re.M) or "roles/" in rel
                  or "playbook" in rel.lower() or "group_vars" in rel or "host_vars" in rel
                  or re.search(r'^\s*(tasks|handlers|roles)\s*:', text, re.M)):
                stack.append("Ansible"); extract_ansible(g, rel, text, ctx)
    return sorted(set(stack))


# ---------- v2: incremental fragments, unresolved, functions, runtime, redaction ----------
def _ctx_serialize(ctx):
    out={}
    for k,v in ctx.items():
        if isinstance(v,set): out[k]={"__set__":sorted(v)}
        elif isinstance(v,list): out[k]=[list(x) if isinstance(x,tuple) else x for x in v]
        else: out[k]=v
    return out
def _merge_ctx(ctx, frag):
    for k,v in frag.items():
        if isinstance(v,dict) and "__set__" in v:
            ctx.setdefault(k,set()).update(v["__set__"])
        elif isinstance(v,list):
            cur=ctx.setdefault(k,[])
            for x in v: cur.append(tuple(x) if k in ("imports","starts","dynamic_dispatch","prefix_dispatch") and isinstance(x,list) else x)
        elif isinstance(v,dict):
            ctx.setdefault(k,{}).update(v)
        elif v is not None:
            ctx[k]=v
def _merge_node(g,n):
    cur=g.nodes.get(n["id"])
    if cur is None: g.nodes[n["id"]]=copy.deepcopy(n); return
    cur["start"]=cur["start"] or n["start"]; cur["end"]=cur["end"] or n["end"]
    if not cur["file"] and n["file"]: cur["file"],cur["line"]=n["file"],n["line"]
    if cur["layer"]=="service" and n["layer"]!="service": cur["layer"]=n["layer"]
def _merge_edge(g,e):
    key=(e["from"],e["to"],e["relation"],e["evidence"])
    if key in g._edge_keys: return
    g._edge_keys.add(key); g.edges.append(copy.deepcopy(e))

def extract_source_cached(g, ctx, rel, path, lang, cache_dir, stats):
    text=read_text(path)
    if text is None: return
    if not cache_dir:
        extract_file(g,rel,text,lang,ctx); stats["misses"]+=1; return
    h=hashlib.sha256(text.encode()).hexdigest()
    key=stable_id(rel,h,EXTRACTOR_VERSION,SCHEMA_VERSION,lang)
    frag_path=Path(cache_dir)/"fragments"/(key+".json")
    if frag_path.exists():
        try:
            frag=json.loads(frag_path.read_text()); stats["hits"]+=1
        except Exception:
            frag=None
    else:
        frag=None
    if frag is None:
        g2=Graph("frag"); ctx2={"imports":[],"starts":[],"rpc_handlers":set(),"rpc_callers":set(),
            "rpc_declared":set(),"ipc_handlers":set(),"ipc_callers":set(),"http_routes":set(),
            "http_callers":set(),"db_tables":set(),"go_module":ctx.get("go_module")}
        extract_file(g2,rel,text,lang,ctx2)
        frag={"rel":rel,"hash":h,"extractor_version":EXTRACTOR_VERSION,
              "schema_version":SCHEMA_VERSION,"nodes":list(g2.nodes.values()),
              "edges":g2.edges,"ctx":_ctx_serialize(ctx2)}
        frag_path.parent.mkdir(parents=True,exist_ok=True)
        frag_path.write_text(json.dumps(frag),encoding="utf-8"); stats["misses"]+=1
    for n in frag["nodes"]: _merge_node(g,n)
    for e in frag["edges"]: _merge_edge(g,e)
    _merge_ctx(ctx,frag["ctx"])

def dedupe_db_edges(g):
    seen={}; kept=[]; removed=0
    for e in g.edges:
        if e["relation"] in ("db_accesses","db_reads","db_writes","db_access_unresolved"):
            k=(e["from"],e["to"],e["relation"])
            if k in seen:
                seen[k]["evidence_count"]=seen[k].get("evidence_count",1)+1; removed+=1; continue
            e["evidence_count"]=1; seen[k]=e
        kept.append(e)
    g.edges=kept; return removed

def unresolved_postprocess(g, ctx, unmatched):
    hypotheses=[]
    def candidates(name, pool):
        first=name.split(".")[0]; last=name.split(".")[-1]
        return sorted(h for h in pool if h!=name and (h.split(".")[0]==first or h.split(".")[-1]==last))[:8]
    for meth in unmatched["rpc_callers_without_handler"]:
        uid="unresolved:rpc:"+meth
        g.node(uid,"contract_unresolved",meth,"", "",0,layer="bridge",
               summary=f"Unresolved RPC contract {meth}: caller exists, no handler found; no handler edge invented.")
        for e in list(g.edges):
            if e["relation"]=="rpc_calls" and e["to"]=="rpc:"+meth:
                e["resolution_status"]="unresolved"
                g.edge(e["from"],uid,"calls_unresolved_contract",e["evidence"],"unresolved-contract",
                       "certain",resolution_status="unresolved")
        for cand in candidates(meth, ctx["rpc_handlers"]):
            ev=next((e["evidence"] for e in g.edges if e["relation"]=="rpc_handles" and e["to"]=="rpc:"+cand), "unresolved:0")
            g.edge(uid,"rpc:"+cand,"contract_maybe_handled_by",ev,"deterministic-candidate",
                   "likely",resolution_status="candidate")
            hypotheses.append(f"{meth} MAYBE handled by {cand} (name similarity only; non-authoritative, not a resolved edge).")
    for ch in unmatched["ipc_invoked_without_handler"]:
        uid="unresolved:ipc:"+ch
        g.node(uid,"contract_unresolved",ch,"","",0,layer="bridge",
               summary=f"Unresolved IPC channel {ch}: invoked, no handler found.")
        for e in list(g.edges):
            if e["relation"]=="ipc_invokes" and e["to"]=="ipc:"+ch:
                e["resolution_status"]="unresolved"
                g.edge(e["from"],uid,"calls_unresolved_contract",e["evidence"],"unresolved-contract",
                       "certain",resolution_status="unresolved")
    for path in unmatched["http_called_not_served"]:
        uid="unresolved:http:"+path
        g.node(uid,"contract_unresolved",path,"","",0,layer="bridge",
               summary=f"Unresolved HTTP route {path}: called, no server route found (may be served dynamically/external).")
        for e in list(g.edges):
            if e["relation"]=="http_calls" and e["to"]=="http:"+path:
                e["resolution_status"]="unresolved"
                g.edge(e["from"],uid,"calls_unresolved_contract",e["evidence"],"unresolved-contract",
                       "likely",resolution_status="unresolved")
    # prefix dispatchers -> deterministic dynamic_registry candidates
    for fid,prefix,ev in ctx.get("prefix_dispatch",[]):
        for h in sorted(ctx["rpc_handlers"])[:200]:
            if h.startswith(prefix):
                g.edge(fid,"rpc:"+h,"contract_dispatched_via",ev,"prefix-dispatcher",
                       "likely",resolution_status="dynamic_registry")
    # dynamic dispatch nodes -> registry candidates
    known = ctx["rpc_handlers"] | ctx["rpc_declared"] | ctx["rpc_callers"]
    for nid,fid,ev,arg in ctx.get("dynamic_dispatch",[]):
        call_file = ev.rpartition(":")[0]
        cands = [(m,r) for m,r in sorted(ctx.get("registry_methods",{}).items())
                 if r.rpartition(":")[0] == call_file][:20]
        for meth,rev in cands:
            if "rpc:"+meth not in g.nodes:
                g.node("rpc:"+meth,"rpc_method",meth,"","",0,layer="bridge",
                       summary=f"RPC method {meth} in a constant-map registry.")
            g.edge(nid,"rpc:"+meth,"contract_maybe_handled_by",rev,"constant-map-registry",
                   "likely",resolution_status="dynamic_registry")
    return hypotheses

def extract_functions(g, root, files, max_depth=6, max_fanout=40):
    defs={}  # name -> (rel,line,lang)
    per_file={}
    for rel,path in files:
        lang=SRC_EXT.get(path.suffix)
        if lang not in ("typescript","javascript","python","rust"): continue
        text=read_text(path)
        if text is None: continue
        found=[]
        for i,line in enumerate(text.splitlines()):
            name=None
            if lang=="python":
                m=re.match(r'\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(',line)
            elif lang=="rust":
                m=re.match(r'\s*(?:pub\s+)?(?:async\s+)?fn\s+([a-z_]\w*)\s*\(',line)
            else:
                m=re.match(r'\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(',line) or \
                  re.match(r'\s*(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(',line)
            if m: name=m.group(1)
            if name and name not in ("if","for","while","return"):
                found.append((i,name)); defs.setdefault(name,(rel,i+1,lang))
        per_file[rel]=(lang,text.splitlines(),found)
    fanout=collections.Counter(); added=0
    for rel,(lang,lines,found) in per_file.items():
        for idx,(start,name) in enumerate(found):
            end=found[idx+1][0] if idx+1<len(found) else len(lines)
            fid="function:"+rel+":"+name
            g.node(fid,"function",name,lang,rel,start+1,layer="service",
                   summary=f"Function {name} in {rel} (opt-in function graph, hidden by default).")
            g.edge("file:"+rel,fid,"contains_function",f"{rel}:{start+1}","function-graph")
            for j in range(start,end):
                for m in re.finditer(r'\b([A-Za-z_]\w*)\s*\(',lines[j]):
                    callee=m.group(1)
                    if callee==name or callee not in defs: continue
                    if fanout[fid]>=max_fanout: break
                    crel,cline,clang=defs[callee]
                    cid="function:"+crel+":"+callee
                    if cid not in g.nodes:
                        g.node(cid,"function",callee,clang,crel,cline,layer="service",
                               summary=f"Function {callee} in {crel} (opt-in function graph).")
                    before=len(g.edges)
                    g.edge(fid,cid,"calls_function",f"{rel}:{j+1}","function-graph","likely")
                    if len(g.edges)>before: fanout[fid]+=1; added+=1
    return {"function_nodes":sum(1 for n in g.nodes.values() if n["kind"]=="function"),
            "call_edges":added,"max_depth":max_depth,"max_fanout":max_fanout,
            "note":"bounded opt-in; depth limit recorded, fan-out capped per function, hidden in HTML by default"}

def runtime_overlay(g, runtime_path):
    stats={"records":0,"matched":0,"unmatched_explicit":0}
    if not runtime_path: return stats
    p=Path(runtime_path); base=p.name
    for ln,line in enumerate(p.read_text(encoding="utf-8",errors="ignore").splitlines(),1):
        if not line.strip(): continue
        rec=None
        try: rec=json.loads(line)
        except Exception:
            m=re.search(r'(?:contract|method|channel|route|topic|table)\s*=\s*"?([\w./:-]+)',line)
            if not m: continue
            rec={"contract":m.group(1)}
            sm=re.search(r'status\s*=\s*(observed|confirmed|contradicted)',line)
            if sm: rec["status"]=sm.group(1)
        name=str(rec.get("contract") or rec.get("method") or rec.get("channel") or
                 rec.get("route") or rec.get("topic") or rec.get("table") or "")
        if not name: continue
        status=rec.get("status") or rec.get("observation_status") or "observed"
        if status not in ("observed","confirmed","contradicted"): status="observed"
        stats["records"]+=1
        targets=[n for n in g.nodes.values() if n["name"]==name and n["kind"] in
                 ("rpc_method","ipc_channel","http_route","event_topic","db_table")]
        oid=f"runtime:{base}:{ln}"
        g.node(oid,"external",f"runtime observation {name}","",base,ln,layer="external",end=True,
               summary=f"Runtime evidence ({status}) for explicit contract {name}; absence of runtime traffic never disproves static edges.")
        if targets:
            stats["matched"]+=1
            for t in targets:
                g.edge(oid,t["id"],"runtime_observes",f"{base}:{ln}","runtime-overlay","certain",
                       observation_status=status)
                for e in g.edges:
                    if e["to"]==t["id"] or e["from"]==t["id"]:
                        if e["observation_status"]=="static_only" or status=="contradicted":
                            e["observation_status"]=status
        else:
            stats["unmatched_explicit"]+=1
            uid="unresolved:runtime:"+name
            g.node(uid,"contract_unresolved",name,"",base,ln,layer="bridge",
                   summary=f"Runtime-observed contract {name} with no static node; explicit id only, no handler invented.")
            g.edge(oid,uid,"runtime_observes",f"{base}:{ln}","runtime-overlay","certain",
                   resolution_status="unresolved",observation_status=status)
    return stats

def apply_redaction(graph, profile):
    g=copy.deepcopy(graph)
    g["meta"]["schema_version"]=SCHEMA_VERSION
    g["meta"]["extractor_version"]=EXTRACTOR_VERSION
    g["meta"]["redaction_profile"]=profile
    g["meta"]["sensitivity"]="confidential architecture artifact; local-only by default"
    def walk(v):
        if isinstance(v,str): return redact_text(v)
        if isinstance(v,list): return [walk(x) for x in v]
        if isinstance(v,dict): return {k:walk(x) for k,x in v.items()}
        return v
    g=walk(g)
    if isinstance(g["meta"].get("cache"), dict):
        g["meta"]["cache"]["cache_dir"] = "[local-cache]"
    if profile=="summary-only":
        idmap = {n["id"]: "node:"+stable_id(n["id"])[:12] for n in g["nodes"]}
        for n in g["nodes"]:
            n["id"] = idmap[n["id"]]
            n["name"]="redacted:"+stable_id(n["name"])[:8]
            n["file"]="redacted:"+stable_id(n["file"])[:8] if n["file"] else ""
            n["summary"]=""; n["aliases"]=[]
        for e in g["edges"]:
            e["from"] = idmap.get(e["from"], "node:"+stable_id(e["from"])[:12])
            e["to"] = idmap.get(e["to"], "node:"+stable_id(e["to"])[:12])
            f,_,ln=e["evidence"].rpartition(":")
            e["evidence"]="redacted:"+stable_id(f)[:8]+":"+ln
        g["meta"]["unmatched"]={k:["redacted:"+stable_id(x)[:8] for x in v]
                                for k,v in g["meta"].get("unmatched",{}).items()}
        g["meta"].pop("db_broad_candidates",None); g["meta"].pop("hypotheses",None)
        g["meta"]["starts"] = []
    return g

def contract_index(graph):
    idx={}; by_id={x["id"]:x for x in graph["nodes"]}
    for e in graph["edges"]:
        for nid,role in ((e["to"],"target"),(e["from"],"source")):
            n=by_id.get(nid)
            if n and n["kind"] in ("rpc_method","ipc_channel","http_route","event_topic","db_table","contract_unresolved"):
                ent=idx.setdefault(n["kind"]+":"+n["name"],{"node":nid,"callers":[],"handlers":[],"declared":[],"other":[]})
                if e["relation"] in ("rpc_calls","ipc_invokes","http_calls","calls_unresolved_contract"):
                    if e["from"] not in ent["callers"]: ent["callers"].append(e["from"])
                elif e["relation"] in ("rpc_handles","ipc_handles","http_serves"):
                    if e["from"] not in ent["handlers"]: ent["handlers"].append(e["from"])
                elif e["relation"]=="rpc_declares":
                    if e["from"] not in ent["declared"]: ent["declared"].append(e["from"])
    return idx

def build(root, opts=None):
    opts = opts or {}
    root = Path(root).resolve()
    g = Graph(root.name)
    ctx = {"imports": [], "starts": [], "rpc_handlers": set(), "rpc_callers": set(),
           "rpc_declared": set(), "ipc_handlers": set(), "ipc_callers": set(),
           "http_routes": set(), "http_callers": set(), "db_tables": set(), "go_module": None}
    files = scan_files(root)
    stack = extract_manifests(g, root, files, ctx)
    stack = sorted(set(stack) | set(extract_iac(g, root, files, ctx)))
    file_set = {rel for rel, _ in files}
    cache_stats = {"hits": 0, "misses": 0, "removed_files": [], "cache_dir": str(opts.get("cache_dir") or "")}
    if opts.get("cache_dir"):
        manifest_path = Path(opts["cache_dir"]) / "manifest.json"
        prev = []
        if manifest_path.exists():
            try: prev = json.loads(manifest_path.read_text()).get("files", [])
            except Exception: prev = []
        cache_stats["removed_files"] = sorted(set(prev) - file_set)
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_text(json.dumps({"schema_version": SCHEMA_VERSION,
            "extractor_version": EXTRACTOR_VERSION, "files": sorted(file_set)}), encoding="utf-8")
    lang_counts = collections.Counter()
    for rel, p in files:
        lang = SRC_EXT.get(p.suffix)
        if not lang: continue
        text = read_text(p)
        if text is None: continue
        lang_counts[lang] += 1
        extract_source_cached(g, ctx, rel, p, lang, opts.get("cache_dir"), cache_stats)
    # multiline IPC: ipcMain.handle(\n  "channel", ...)
    for rel, p in files:
        if p.suffix not in (".ts", ".tsx", ".js", ".mjs"): continue
        text = read_text(p) or ""
        for m in re.finditer(r'ipcMain\.(?:handle|on)\(\s*["\']([^"\']+)["\']', text):
            ln = text[:m.start()].count("\n") + 1
            nid = "ipc:" + m.group(1)
            g.node(nid, "ipc_channel", m.group(1), "", rel, ln, layer="bridge",
                   summary=f"Electron IPC channel {m.group(1)}.")
            g.edge("file:" + rel, nid, "ipc_handles", f"{rel}:{ln}", "electron-ipc")
            ctx["ipc_handlers"].add(m.group(1))
    resolve_imports(g, ctx, file_set)
    # contract join edges: caller file -> rpc node -> handler file already exist;
    # add explicit method->handler reverse for flow tracing
    for e in list(g.edges):
        if e["relation"] in ("rpc_handles", "ipc_handles", "http_serves"):
            g.edge(e["to"], e["from"], e["relation"] + "_by", e["evidence"], e["extractor"], e["confidence"])
    db_deduped = dedupe_db_edges(g)
    fn_stats = extract_functions(g, root, files, opts.get("max_depth",6), opts.get("max_fanout",40)) if opts.get("functions") else None
    unmatched = {
        "rpc_callers_without_handler": sorted(ctx["rpc_callers"] - ctx["rpc_handlers"]),
        "rpc_handlers_never_called": sorted(ctx["rpc_handlers"] - ctx["rpc_callers"] - ctx["rpc_declared"]),
        "rpc_declared_not_handled": sorted(ctx["rpc_declared"] - ctx["rpc_handlers"]),
        "ipc_invoked_without_handler": sorted(ctx["ipc_callers"] - ctx["ipc_handlers"]),
        "http_called_not_served": sorted(ctx["http_callers"] - ctx["http_routes"]),
    }
    hypotheses = unresolved_postprocess(g, ctx, unmatched)
    runtime_stats = runtime_overlay(g, opts.get("runtime"))
    meta = {"project": root.name, "schema_version": SCHEMA_VERSION,
            "extractor_version": EXTRACTOR_VERSION,
            "tree_sitter": tree_sitter_status() if opts.get("tree_sitter","auto")!="off" else {"available": False, "mode": "disabled by flag"},
            "cache": cache_stats, "db_edges_deduped": db_deduped,
            "db_broad_candidates": ctx.get("db_broad_candidates", [])[:200],
            "hypotheses": hypotheses[:100], "runtime": runtime_stats,
            "functions": fn_stats, "stack": stack, "language_files": dict(lang_counts),
            "starts": [{"node": s[0], "evidence": s[1], "what": s[2]} for s in ctx["starts"]],
            "unmatched": unmatched,
            "counts": {"nodes": len(g.nodes), "edges": len(g.edges),
                       "by_kind": dict(collections.Counter(n["kind"] for n in g.nodes.values())),
                       "by_layer": dict(collections.Counter(n["layer"] for n in g.nodes.values())),
                       "by_relation": dict(collections.Counter(e["relation"] for e in g.edges)),
                       "by_confidence": dict(collections.Counter(e["confidence"] for e in g.edges))}}
    return {"meta": meta, "nodes": sorted(g.nodes.values(), key=lambda n: n["id"]),
            "edges": g.edges}

def report_md(graph, source_note=""):
    m = graph["meta"]; nodes = {n["id"]: n for n in graph["nodes"]}
    starts = [n for n in graph["nodes"] if n["start"]]
    ends = [n for n in graph["nodes"] if n["end"]]
    L = [f"# Unwire report — {m['project']}", ""]
    if source_note: L += [source_note, ""]
    L += [f"**Stack detected:** {', '.join(m['stack']) or 'unknown'}",
          f"**Source files by language:** {m['language_files']}",
          f"**Graph:** {m['counts']['nodes']} nodes, {m['counts']['edges']} edges", "",
          "## Counts", "",
          f"- By kind: {m['counts']['by_kind']}",
          f"- By layer: {m['counts']['by_layer']}",
          f"- By relation: {m['counts']['by_relation']}",
          f"- By confidence: {m['counts']['by_confidence']}", "",
          "## Start nodes (where code starts)", ""]
    for n in sorted(starts, key=lambda x: x["id"]):
        L.append(f"- `{n['name']}` ({n['kind']}/{n['layer']}) — {n['file']}:{n['line']} — {n['summary']}")
    L += ["", "## End / leaf nodes (where code ends)", ""]
    by_kind = collections.defaultdict(list)
    for n in ends: by_kind[n["kind"]].append(n)
    for kind in sorted(by_kind):
        names = sorted(n["name"] for n in by_kind[kind])
        L.append(f"- **{kind}** ({len(names)}): " + ", ".join(f"`{x}`" for x in names[:60])
                 + (" …" if len(names) > 60 else ""))
    iac = [n for n in graph["nodes"] if n["kind"].startswith(("tf_","ansible_","k8s_","helm_","cfn_"))]
    if iac:
        L += ["", "## Infrastructure (IaC) in the same graph", ""]
        byk = collections.defaultdict(list)
        for n in iac: byk[n["kind"]].append(n["name"])
        for kind in sorted(byk):
            names = sorted(byk[kind])
            L.append(f"- **{kind}** ({len(names)}): " + ", ".join(f"`{x}`" for x in names[:40])
                     + (" …" if len(names) > 40 else ""))
        L.append("")
        L.append("Combined flow example: playbook/service (START) -> role/module -> "
                 "task/resource -> handler/depends_on -> target host/managed resource (END), "
                 "in the same graph as the application code that runs on it.")
    L += ["", "## Unmatched contracts (honest gaps)", ""]
    for k, v in m["unmatched"].items():
        L.append(f"- **{k}** ({len(v)}): " + (", ".join(f"`{x}`" for x in v[:40]) or "none")
                 + (" …" if len(v) > 40 else ""))
    L += ["", "## V2 trust / safety / scale", "",
          f"- schema_version: {m.get('schema_version')} · extractor: {m.get('extractor_version')} · redaction_profile: {m.get('redaction_profile','redacted')} (redaction applied BEFORE serialization; graph.json is a confidential architecture artifact, local-only by default)",
          f"- tree-sitter: {m.get('tree_sitter')}",
          f"- incremental cache: {m.get('cache')} (keyed by file hash + extractor/schema version; deleted files listed and their nodes/edges/dependents invalidated by recomputed resolution)",
          f"- DB precision: explicit SQL/ORM/DDL = certain table edges; repository/model = likely with mapping rule; connection/client = connection-level only (never table-level); dynamic SQL = db_access_unresolved; logical DB edges deduped: {m.get('db_edges_deduped')}",
          f"- runtime overlay: {m.get('runtime')} (explicit contract ids only; absence never disproves a static edge)",
          f"- function graph: {m.get('functions')}", "",
          "## Unresolved contracts & hypotheses (report-only)", "",
          "Unresolved contracts are explicit `contract_unresolved` nodes with "
          "`calls_unresolved_contract` edges and resolution_status; deterministic "
          "candidates use `contract_maybe_handled_by`/`contract_dispatched_via`. "
          "Hypotheses below are NON-AUTHORITATIVE and are not graph edges:", ""]
    for h in m.get("hypotheses", [])[:40]: L.append(f"- {h}")
    if not m.get("hypotheses"): L.append("- none")
    L += ["", "## Appendix: broad DB candidates (no edge emitted)", ""]
    for c in m.get("db_broad_candidates", [])[:40]:
        L.append(f"- `{c['file']}:{c['line']}` candidate table `{c['table_candidate']}` — {c['reason']}")
    if not m.get("db_broad_candidates"): L.append("- none")
    L += ["", "## How to verify", "",
          "```bash",
          "python3 ~/workspace/custom-skills/unwire/scripts/unwire.py <project> --out <outdir> [--redaction redacted|full|summary-only] [--functions] [--runtime overlay.jsonl]",
          "python3 ~/workspace/custom-skills/unwire/scripts/verify.py <outdir>/graph.json",
          "python3 -m unittest discover -s ~/workspace/custom-skills/unwire/tests -v",
          "```", "",
          "Every edge in graph.json carries `evidence` (file:line), `extractor` and",
          "`confidence`. Spot-check any edge by opening that file at that line.",
          "Edges are deterministic pattern matches only; summaries are templated from",
          "code facts. Dynamic dispatch (computed method/channel names, reflection,",
          "runtime-registered routes) can be missed — see SKILL.md limits.", ""]
    return "\n".join(L)

HTML_TEMPLATE = r"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; connect-src 'none'">
<title>Unwire — __PROJECT__</title>
<style>
*{box-sizing:border-box}
html,body{height:100%}
body{font-size:15px;margin:0;font-family:Inter,system-ui,-apple-system,"Segoe UI",sans-serif;background:#0a0f1c;color:#e8eefc;display:flex;overflow:hidden}
button,select,input{font:inherit;background:#182238;color:#e8eefc;border:1px solid #31436e;border-radius:8px;padding:6px 10px;font-size:13px}
button{cursor:pointer;transition:background .12s,border-color .12s}
button:hover{background:#223258;border-color:#4a66a3}
button.active{background:#2f6fed;border-color:#2f6fed;color:#fff}
input:focus,select:focus{outline:2px solid #2f6fed;outline-offset:0}
::-webkit-scrollbar{width:9px;height:9px}::-webkit-scrollbar-thumb{background:#2b3c63;border-radius:5px}::-webkit-scrollbar-track{background:transparent}
/* ---------- left panel ---------- */
#side{width:232px;min-width:232px;overflow-y:auto;padding:16px 14px;background:linear-gradient(180deg,#121a2e,#0e1526);border-right:1px solid #243354;z-index:5}
#side h2{font-size:17px;margin:0 0 2px;letter-spacing:.2px}
#side h3{font-size:11px;text-transform:uppercase;letter-spacing:.12em;color:#8fa6cf;margin:18px 0 8px}
.small{font-size:12px;color:#9db4dd;line-height:1.45}
#meta{font-size:12px;color:#8fa6cf;line-height:1.5}
#search{width:100%;margin-top:12px;padding:9px 11px;border-radius:10px}
#searchResults{margin-top:6px;display:none;flex-direction:column;gap:2px}
.sr-item{padding:6px 9px;border-radius:8px;cursor:pointer;font-size:12.5px;background:#16203a;border:1px solid #243354}
.sr-item:hover{background:#1e2c4f}
.sr-item .k{color:#8fa6cf;font-size:11px;margin-left:6px}
.chips{display:flex;flex-wrap:wrap;gap:5px}
.chip{font-size:11.5px;padding:3px 9px;border-radius:999px;background:#182238;border:1px solid #31436e;cursor:pointer;user-select:none;display:inline-flex;gap:5px;align-items:center}
.chip:hover{border-color:#4a66a3}
.chip.off{opacity:.38;text-decoration:line-through}
.chip .dot{width:8px;height:8px;border-radius:50%;flex:none}
.chip .cnt{color:#8fa6cf}
.toggles{display:flex;flex-direction:column;gap:6px;font-size:13px}
.toggles label{display:flex;gap:8px;align-items:center;cursor:pointer;color:#c9d7f2}
.toggles input{accent-color:#2f6fed;width:15px;height:15px}
#layerFilter{width:100%}
.flowbtns{display:flex;flex-wrap:wrap;gap:5px}
.flowbtns button{font-size:11.5px;padding:4px 9px;border-radius:999px;font-family:ui-monospace,monospace}
.hint{font-size:11.5px;color:#7288ad;line-height:1.6}
.hint b{color:#a9bfe6;font-weight:600}
kbd{background:#1c2947;border:1px solid #31436e;border-bottom-width:2px;border-radius:4px;padding:0 5px;font-size:11px;font-family:inherit}
/* ---------- stage ---------- */
#main{flex:1;display:flex;flex-direction:column;min-width:0}
#bar{padding:9px 14px;background:#101830;border-bottom:1px solid #243354;display:flex;gap:8px;flex-wrap:wrap;align-items:center;z-index:4}
#bar .spacer{flex:1}
#counts{font-size:12.5px;color:#9db4dd;font-variant-numeric:tabular-nums}
#counts b{color:#e8eefc}
#focusChip{display:none;background:#3a2a12;border:1px solid #8a6420;color:#ffd479;border-radius:999px;padding:4px 11px;font-size:12px;cursor:pointer}
#stage{flex:1;position:relative;overflow:hidden;background:#0a0f1c;
 background-image:radial-gradient(circle,#26355c 1.1px,transparent 1.2px);background-size:26px 26px}
#svg{position:absolute;inset:0;width:100%;height:100%;display:block;touch-action:none;cursor:grab}
#svg.panning{cursor:grabbing}
#svg.dragging-node{cursor:grabbing}
/* nodes */
.node{cursor:pointer}
.node .halo{fill:transparent;stroke:transparent;stroke-width:2}
.node .body{stroke-width:1.6}
.node .icon{fill:#fff;font-weight:700;text-anchor:middle;pointer-events:none;dominant-baseline:central}
.node .nlabel{fill:#dbe6fb;text-anchor:middle;pointer-events:none;font-weight:500;
 paint-order:stroke;stroke:#0a0f1c;stroke-width:3.5px;stroke-linejoin:round}
.node .badge-txt{fill:#08130c;font-weight:800;text-anchor:middle;pointer-events:none;dominant-baseline:central}
.node.is-start .halo{stroke:#5ee38d;stroke-opacity:.85}
.node.is-end .halo{stroke:#ffb020;stroke-opacity:.8}
.node.is-unresolved .body{stroke:#ff5d5d;stroke-dasharray:4 3}
.node.sel .halo{stroke:#fff;stroke-opacity:1;stroke-width:2.6}
.node.hov .halo{stroke:#bcd2ff;stroke-opacity:.95}
.node.dim,.edge-g.dim{opacity:.13}
.node,.edge-g{transition:opacity .15s}
#stage.labels-off .nlabel{display:none}
#stage.labels-off .node.sel .nlabel,#stage.labels-off .node.hov .nlabel{display:block}
#stage[data-zoom="far"] .nlabel{display:none}
#stage[data-zoom="far"] .node.hub .nlabel,#stage[data-zoom="far"] .node.sel .nlabel,
#stage[data-zoom="far"] .node.hov .nlabel,#stage[data-zoom="far"] .node.is-start .nlabel{display:block}
/* edges — BIG obvious arrows: thick, bright, animated flow direction */
.edge{fill:none;stroke-opacity:.9;stroke-width:2.9;stroke-linecap:round}
.edge.likely{stroke-dasharray:7 4;stroke-opacity:.82;stroke-width:2.6}
.edge.unres{stroke-dasharray:3 4.5;stroke-opacity:.94;stroke-width:2.9}
.edge-g.hov .edge,.edge-g.sel .edge{stroke-opacity:1;stroke-width:4.4}
.edge-flow{fill:none;stroke:#ffffff;stroke-opacity:.5;stroke-width:4.6;stroke-linecap:round;
 stroke-dasharray:.1 17;pointer-events:none;animation:flowdash .85s linear infinite}
.edge-g.hov .edge-flow,.edge-g.sel .edge-flow{stroke-opacity:.95;stroke-width:5.4}
@keyframes flowdash{to{stroke-dashoffset:-17.1}}
@media (prefers-reduced-motion:reduce){.edge-flow{animation:none}}
.edge-hit{fill:none;stroke:transparent;stroke-width:13;cursor:pointer;pointer-events:stroke}
.edge-label{display:none;pointer-events:none}
.edge-label rect{fill:#16233f;stroke:#4a66a3;stroke-width:1}
.edge-label text{fill:#cfe0ff;font-size:10.5px;font-family:ui-monospace,monospace;text-anchor:middle;dominant-baseline:central}
#stage.edge-labels-all .edge-label,.edge-g.hov .edge-label,.edge-g.sel .edge-label,
.edge-g.trace .edge-label{display:block}
/* trace mode */
.edge-g.trace .edge{stroke:#ffe066;stroke-opacity:1;stroke-width:5;
 filter:drop-shadow(0 0 5px rgba(255,224,102,.85))}
.edge-g.trace .edge-flow{stroke:#fff7cc;stroke-opacity:1;stroke-width:6;animation-duration:.45s}
.node.trace-node .halo{stroke:#ffe066;stroke-opacity:1;stroke-width:3}
.node .trace-badge{fill:#ffe066;stroke:#0a0f1c;stroke-width:1.8}
.node .trace-badge-txt{fill:#201a00;font-weight:800;text-anchor:middle;pointer-events:none;dominant-baseline:central}
#stage.tracing .node:not(.trace-node),#stage.tracing .edge-g:not(.trace){opacity:.14}
#stage.tracing .node.trace-node .nlabel{display:block}
/* flow columns */
.col-band{fill:rgba(47,111,237,.05);stroke:rgba(96,140,220,.16);stroke-width:1}
.col-head{fill:#a9c6ff;font-size:17px;font-weight:800;letter-spacing:.14em;text-anchor:middle}
.col-arrow{fill:#5ee38d;font-size:26px;font-weight:800;text-anchor:middle;opacity:.9}
/* chain strip A --> B --> C --> END */
#chainStrip{position:absolute;top:12px;left:50%;transform:translateX(-50%);z-index:7;display:none;
 max-width:calc(100% - 130px);overflow-x:auto;white-space:nowrap;background:rgba(14,20,38,.96);
 border:1.5px solid #ffe066;border-radius:13px;padding:9px 13px;box-shadow:0 8px 28px rgba(0,0,0,.5)}
#chainStrip.open{display:block}
#chainStrip .chip-node{background:#22335a;border:1.5px solid #4a66a3;color:#e8eefc;border-radius:9px;
 padding:4px 9px;font-size:12.5px;font-weight:600;cursor:pointer}
#chainStrip .chip-node:hover{border-color:#ffe066}
#chainStrip .chip-node .num{color:#ffe066;font-weight:800;margin-right:5px}
#chainStrip .chip-arrow{color:#ffe066;font-weight:800;font-size:15px;margin:0 5px;vertical-align:middle}
#chainStrip .chip-rel{color:#8fc3ff;font-family:ui-monospace,monospace;font-size:10.5px;vertical-align:middle}
#exitTrace{background:#3d2c08;border-color:#ffe066;color:#ffe066;margin-left:11px;font-weight:700}
#flowCue{font-size:12.5px;font-weight:700;color:#a9c6ff;letter-spacing:.03em;white-space:nowrap}
#flowCue .arr{color:#5ee38d;font-weight:800}
/* floating controls */
#zoomCtl{position:absolute;right:16px;top:14px;display:flex;flex-direction:column;gap:5px;z-index:6;align-items:stretch}
#zoomCtl button{width:42px;height:36px;font-size:17px;padding:0;border-radius:9px;background:rgba(20,30,54,.92);backdrop-filter:blur(4px)}
#zoomCtl button.wide{width:auto;font-size:12px;padding:0 10px;height:32px}
#zoomPct{text-align:center;font-size:12px;color:#c9d7f2;background:rgba(20,30,54,.92);border:1px solid #31436e;border-radius:9px;padding:5px 0;font-variant-numeric:tabular-nums}
#legend{position:absolute;left:14px;bottom:14px;z-index:6;background:rgba(16,24,46,.9);border:1px solid #2a3c66;border-radius:11px;padding:9px 12px;font-size:11.5px;color:#b9c9e8;line-height:1.75;backdrop-filter:blur(4px)}
#legend .sw{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:7px;vertical-align:-1px}
#legend .ln{display:inline-block;width:18px;border-top:2px solid;margin-right:7px;vertical-align:middle}
#minimapWrap{position:absolute;right:16px;bottom:14px;z-index:6;background:rgba(13,20,38,.92);border:1px solid #2a3c66;border-radius:11px;padding:6px;backdrop-filter:blur(4px)}
#minimap{display:block;cursor:pointer;border-radius:7px}
/* detail panel */
#detail{position:absolute;top:0;right:0;bottom:0;width:min(384px,94vw);background:rgba(15,22,40,.97);border-left:1px solid #2a3c66;z-index:8;overflow-y:auto;padding:16px;transform:translateX(105%);transition:transform .18s ease;box-shadow:-14px 0 34px rgba(0,0,0,.45)}
#detail.open{transform:none}
#detail h3{font-size:15px;margin:0 26px 8px 0;word-break:break-word;line-height:1.35}
#detail h4{font-size:11px;text-transform:uppercase;letter-spacing:.11em;color:#8fa6cf;margin:18px 0 7px}
#detailClose{position:absolute;top:12px;right:12px;width:30px;height:30px;padding:0;border-radius:8px}
.badge{display:inline-block;padding:1.5px 8px;border-radius:999px;background:#22335a;font-size:11px;margin:0 4px 5px 0;color:#c9d7f2}
.badge.start{background:#123d24;color:#5ee38d}.badge.end{background:#3d2c08;color:#ffb020}
.badge.unres{background:#3d1414;color:#ff8a8a}
.item{font-size:12.5px;padding:6px 8px;border-radius:8px;cursor:pointer;line-height:1.45}
.item:hover{background:#1a2745}
.item .rel{color:#8fc3ff;font-family:ui-monospace,monospace;font-size:11.5px}
.ev{color:#7288ad;font-family:ui-monospace,monospace;font-size:11px;word-break:break-all}
.detail-actions{display:flex;gap:7px;margin-top:12px;flex-wrap:wrap}
/* node-click explain: connected flow, extractive, offline */
.flow-explain{margin-top:14px;border:1.5px solid #3d568c;border-radius:12px;padding:12px;background:rgba(22,35,63,.55)}
.flow-explain h4{margin-top:0!important;color:#ffe066!important;font-size:13px!important;text-transform:none!important;letter-spacing:0!important}
.flow-diagram{display:flex;flex-direction:column;align-items:stretch;gap:0;margin:10px 0}
.flow-node{display:block;width:100%;text-align:left;font-size:12.5px;line-height:1.4;padding:7px 9px;border-radius:9px;border:1px solid #3d568c;background:#16233f;color:#e8eefc;cursor:pointer;word-break:break-word}
.flow-node:hover{border-color:#8fc3ff}
.flow-node.this{border:2px solid #ffe066;background:#2a2a12;color:#fff7d6;font-weight:700;cursor:default;text-align:center}
.flow-arrow{text-align:center;font-size:11px;color:#8fc3ff;font-family:ui-monospace,monospace;padding:2px 0;line-height:1.35}
.flow-steps{margin:6px 0 0;padding-left:20px;font-size:12.5px;line-height:1.55}
.flow-steps li{margin:5px 0}
.flow-group{font-size:11px;text-transform:uppercase;letter-spacing:.1em;color:#8fa6cf;margin:12px 0 2px;font-weight:700}
.flow-jump{cursor:pointer;text-decoration:underline dotted;text-underline-offset:2px}
.flow-unknown{color:#ff8a8a;font-weight:700}
.flow-more{margin-top:8px}
body.story-mode .flow-explain{border-color:#c9a227;background:#fffdf2}
body.story-mode .flow-explain h4{color:#7a5c00!important}
body.story-mode .flow-node{background:#fff;color:#263650;border-color:#c4d0e2}
body.story-mode .flow-node:hover{border-color:#5b83c4}
body.story-mode .flow-node.this{background:#fff3c4;color:#4a3800;border-color:#c9a227}
body.story-mode .flow-arrow{color:#46618f}
body.story-mode .flow-group{color:#71809a}
body.story-mode .flow-unknown{color:#b3261e}
/* ---------- architecture cards (default view) ---------- */
#side.collapsed{display:none}
#crumb{position:absolute;top:12px;left:14px;z-index:7;display:none;background:rgba(14,20,38,.96);
 border:1.5px solid #4a66a3;border-radius:11px;padding:7px 12px;font-size:14px;font-weight:600}
#crumb.open{display:block}
#crumb button{margin-left:9px;padding:3px 10px;font-size:13px}
.card{cursor:pointer}
.card .card-bg{fill:#16233f;stroke:#3d568c;stroke-width:1.6}
.card:hover .card-bg{stroke:#8fc3ff;stroke-width:2.4}
.card.sel .card-bg{stroke:#ffffff;stroke-width:3}
.card.is-start .card-bg{stroke:#5ee38d;stroke-width:2.6}
.card.is-end .card-bg{stroke:#ffb020;stroke-width:2.6}
.card.is-unresolved .card-bg{stroke:#ff5d5d;stroke-width:2.6;stroke-dasharray:7 4}
.card.dim{opacity:.15}
.card-title{fill:#f2f6ff;font-size:16px;font-weight:700;pointer-events:none}
.card-sub{fill:#a9c6ff;font-size:12.5px;font-weight:600;pointer-events:none}
.card-ex{fill:#8fa6cf;font-size:11.5px;pointer-events:none}
.card-badge-txt{fill:#08130c;font-size:10.5px;font-weight:800;text-anchor:middle;pointer-events:none}
#stage.card-mode .edge-label{display:block}
#stage.card-mode .edge-label text{font-size:12px;font-weight:700}
#stage.card-mode .edge{stroke-width:3.2}
.trace-num{fill:#ffe066;stroke:#0a0f1c;stroke-width:2}
.trace-num-txt{fill:#201a00;font-size:14px;font-weight:800;text-anchor:middle;pointer-events:none}
/* ---------- storyboard (DEFAULT landing, clean light) ---------- */
#storyboard{position:absolute;inset:0;overflow-y:auto;background:#F4F6F9;color:#17233b;z-index:6;display:none}
body.story-mode #storyboard{display:block}
body.story-mode #minimapWrap,body.story-mode #legend,body.story-mode #zoomCtl,
body.story-mode #chainStrip,body.story-mode #crumb,body.story-mode #flowCue,
body.story-mode #graphControls,body.story-mode #layoutFlowBtn,
body.story-mode #layoutForceBtn,body.story-mode #relayoutBtn,
body.story-mode #side,body.story-mode #sideToggle,
body.story-mode #counts{display:none!important}
#storySearchWrap{display:none;position:relative;margin-left:6px}
body.story-mode #storySearchWrap{display:inline-block}
#storySearch{width:190px;padding:6px 10px;border-radius:999px;background:#fff;color:#17233b;border:1px solid #c4d0e2}
#storySearchResults{position:absolute;top:calc(100% + 6px);left:0;width:320px;max-height:60vh;overflow-y:auto;display:none;flex-direction:column;gap:2px;background:#fff;border:1px solid #d7dee9;border-radius:12px;padding:6px;box-shadow:0 14px 34px rgba(23,35,59,.22);z-index:30}
#storySearchResults .sr-item{background:#fff;color:#263650;border-color:#e3eaf4}
#storySearchResults .sr-item:hover{background:#eef3fb}
#storySearchResults .sr-item .k{color:#71809a}
body.story-mode #stage{background:#F4F6F9;background-image:none}
body.story-mode #detail{background:#ffffff;color:#17233b;border-left:1px solid #d7dee9;box-shadow:-14px 0 34px rgba(23,35,59,.16)}
body.story-mode #detail .small{color:#52627d}
body.story-mode #detail .ev{color:#71809a}
body.story-mode #detail .item:hover{background:#eef3fb}
body.story-mode #detail .badge{background:#e8eef7;color:#33465f}
body.story-mode #detail h4{color:#71809a}
#storyGrid{display:grid;grid-template-columns:232px minmax(360px,680px);gap:16px;justify-content:center;padding:8px 16px 16px}
#storyGrid.outline-hidden{grid-template-columns:minmax(360px,680px)}
#storyGrid.outline-hidden #storyOutline{display:none}
#storyOutline{display:block;position:sticky;top:0;align-self:start;max-height:calc(100vh - 110px);overflow-y:auto;background:#fff;border:1px solid #d7dee9;border-radius:14px;padding:12px}
#storyOutline h3{font-size:11px;text-transform:uppercase;letter-spacing:.12em;color:#71809a;margin:14px 0 7px}
#storyOutline h3:first-child{margin-top:0}
.outline-item{display:block;width:100%;text-align:left;background:#fff;color:#263650;border:1px solid transparent;border-radius:9px;padding:6px 9px;font-size:13px;word-break:break-word}
.outline-item:hover{background:#eef3fb;border-color:#d7dee9}
.outline-item.active{background:#e3edff;border-color:#2f6fed;font-weight:700}
.outline-item .k{color:#71809a;font-size:11px}
#storyMain{min-width:0}
#journeyHead{background:#fff;border:1px solid #d7dee9;border-radius:14px;padding:8px 14px;margin-bottom:8px}
#journeyHead h2{font-size:17px;margin:0 0 2px;word-break:break-word}
#journeyHead .sub{font-size:12px;color:#52627d;line-height:1.35}
#journeyTypeBar{display:none;gap:5px;align-items:center;margin-left:10px}
body.story-mode #journeyTypeBar{display:inline-flex}
#journeyTypeBar button{border-radius:999px;padding:4px 12px;font-size:12.5px;font-weight:600}
#journeyTypeBar button.active{background:#2f6fed;border-color:#2f6fed;color:#fff}
.journey-nav{display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin-top:6px}
.journey-nav button,.journey-nav select{padding:4px 9px}
.journey-nav button,.journey-nav select{background:#fff;color:#263650;border:1px solid #c4d0e2}
.journey-nav button:hover{background:#eef3fb}
#journeyPos{font-size:13px;font-weight:700;color:#33465f}
.static-label{display:inline-block;background:#e8eef7;color:#33465f;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:600}
.story-card{display:block;width:100%;max-width:640px;min-width:320px;min-height:66px;margin:0 auto;text-align:left;background:#fff;color:#17233b;border:1.5px solid #c4d0e2;border-left:7px solid #5b8def;border-radius:13px;padding:8px 14px;cursor:pointer;box-shadow:0 2px 8px rgba(23,35,59,.06)}
.story-card:hover{border-color:#2f6fed}
.story-card.sel{border-color:#2f6fed;box-shadow:0 0 0 3px #bfd6ff}
.story-card.is-start{border-left-color:#1da851}
.story-card.is-end{border-left-color:#e8930c}
.story-card.is-unresolved{border-style:dashed;border-color:#e5484d;border-left:7px dashed #e5484d;background:#fff7f7}
.story-card.is-candidate{border-style:dashed;border-color:#b96f00;border-left:7px dashed #b96f00;background:#fffaf0}
.stage-badge{display:inline-block;font-size:10.5px;font-weight:800;letter-spacing:.1em;color:#2f6fed;margin-bottom:1px;line-height:1.2}
.is-start .stage-badge{color:#14803d}.is-end .stage-badge{color:#b96f00}.is-unresolved .stage-badge{color:#c62f34}
.is-candidate .stage-badge{color:#b96f00}
.story-title{font-size:16px;font-weight:700;line-height:1.25;word-break:break-word}
.story-sub{font-size:12px;color:#52627d;margin-top:1px;line-height:1.35;word-break:break-word}
.story-connector{max-width:640px;height:19px;margin:0 auto;display:flex;align-items:center;justify-content:center;gap:8px;color:#33465f;position:relative}
.story-connector::before{content:"";position:absolute;left:50%;top:0;bottom:0;width:3px;margin-left:-1.5px;background:#bfd6ff;border-radius:2px;z-index:0}
.story-connector>*{position:relative;z-index:1;background:#F4F6F9;padding:0 2px}
.story-connector .rel,.story-connector .class-tag{padding:0 9px}
.story-connector .arrow{color:#2f6fed;font-size:15px;line-height:1;font-weight:800}
.story-connector.is-candidate .arrow{color:#b96f00}
.story-connector .rel{display:inline-block;background:#e3edff;color:#1d4fa3;border-radius:999px;padding:1px 10px;font-size:12px;font-weight:700;font-family:ui-monospace,monospace}
.story-connector .class-tag{display:inline-block;background:#e8eef7;color:#52627d;border-radius:999px;padding:1px 9px;font-size:11.5px;font-weight:600}
.story-connector .class-tag.dispatch{background:#e6f4ea;color:#14803d}
.story-connector .class-tag.candidate{background:#fff1d6;color:#8a5a00;border:1px dashed #b96f00}
.story-connector .class-tag.unresolved{background:#ffe3e3;color:#c62f34}
.story-connector .class-tag.external{background:#f3e8ff;color:#6d28a8;border:1px solid #c9a6e8}
.collapse-wrap{position:relative;max-width:640px;margin:0 auto;text-align:center;padding:3px 0}
.collapse-wrap::before{content:"";position:absolute;left:50%;top:0;bottom:0;width:3px;margin-left:-1.5px;background:#2f6fed;border-radius:2px}
.collapse-steps{display:inline-block;position:relative;z-index:1;margin:0 auto;background:#fff;color:#33465f;border:1.5px dashed #aebdd2;border-radius:999px;padding:4px 16px;font-size:13px;font-weight:700}
.collapse-steps:hover{background:#eef3fb;border-color:#2f6fed}
.journey-empty{background:#fff;border:1.5px dashed #aebdd2;border-radius:14px;padding:18px;font-size:14px;line-height:1.6;color:#33465f}
.branch-box{max-width:640px;margin:5px auto 0;text-align:center}
.branch-btn{background:#fff;color:#52627d;border:1px dashed #aebdd2;font-size:12.5px;border-radius:999px;padding:4px 13px}
.branch-btn:hover{background:#eef3fb}
.branch-chip{display:inline-block;background:#fff;border:1px solid #d7dee9;color:#33465f;border-radius:999px;padding:3px 11px;font-size:12.5px;margin:3px;cursor:pointer}
.branch-chip:hover{border-color:#2f6fed}
.cycle-marker{color:#b96f00;font-weight:700}
@media (max-width:900px){#storyGrid{grid-template-columns:minmax(320px,680px)}#storyOutline{position:static;max-height:190px}}
body.story-mode #detail{width:min(330px,94vw)}
/* flow overlay */
#flowOut{position:absolute;inset:0;overflow-y:auto;padding:20px 26px;background:rgba(10,15,28,.97);z-index:7;display:none}
#flowOut h3{font-size:16px;margin:0 0 6px}
#flowOut h4{font-size:11px;text-transform:uppercase;letter-spacing:.11em;color:#8fa6cf;margin:18px 0 7px}
@media (max-width:820px){#side{display:none}}
</style></head><body>
<aside id="side">
 <h2>Unwire — __PROJECT__</h2>
 <div id="meta"></div>
 <input id="search" placeholder="Search node / method / file…  (Enter = focus + zoom)" autocomplete="off">
 <div id="searchResults"></div>
 <div id="graphControls">
 <h3>Kinds (click to toggle)</h3>
 <div class="chips" id="kindChips"></div>
 <h3>Layer</h3>
 <select id="layerFilter"><option value="">All layers</option></select>
 <h3>Show</h3>
 <div class="toggles">
  <label><input type="checkbox" id="tglLabels" checked> Labels</label>
  <label><input type="checkbox" id="tglUnresolved"> Unresolved only (+ callers)</label>
  <label><input type="checkbox" id="tglStartEnd"> Starts &amp; ends only</label>
  <label><input type="checkbox" id="showTests"> Tests</label>
  <label><input type="checkbox" id="showFunctions"> Functions</label>
  <label><input type="checkbox" id="tglEdgeLabels"> All edge labels</label>
 </div>
 <h3>A–Z flow trace — click a flow</h3>
 <div class="flowbtns" id="flowBtns"></div>
 <div class="hint" style="margin-top:6px">Or click any node → <b>Trace A–Z</b> to see its
  numbered chain: 1 START → 2 → 3 → … → END.</div>
 <h3>How to read</h3>
 <div class="hint">
  <b>Arrows point in the direction of call / data flow</b> — follow the big arrowheads
  and the moving dots from <b>START (left)</b> to <b>END (right)</b>.<br><br>
  <b>Green ring</b> = START (entrypoint). <b>Amber ring</b> = END/leaf
  (DB, external, env, port). <b>Red dashed</b> = unresolved contract —
  called but no handler proven. Solid edge = certain, dashed = likely/unresolved.<br><br>
  Drag background to pan · scroll to zoom to cursor · drag a node to move it ·
  hover highlights neighbours + shows the relation label · click node/edge for evidence.<br><br>
  Keys: <kbd>+</kbd>/<kbd>−</kbd> zoom · <kbd>0</kbd> fit · <kbd>Esc</kbd> clear / exit trace.
  Default <b>Storyboard</b> shows one typed journey at a time (Execution / Dependency / Data / Unresolved — imports never masquerade as execution). <b>System Map</b> groups everything into ~25 big cards. <b>Explore Graph</b> shows the dense 220-node slice.
 </div>
 </div>
</aside>
<div id="main">
 <div id="bar">
  <button id="sideToggle" title="Show/hide panel">☰</button>
  <button data-view="storyboard" class="active">Storyboard</button>
  <button data-view="system">System Map</button>
  <button data-view="explore" title="Dense 220-node slice for power use">Explore Graph</button>
  <span id="journeyTypeBar" role="tablist" aria-label="Journey type"></span>
  <span id="storySearchWrap"><input id="storySearch" placeholder="Search node / method / file…" autocomplete="off" aria-label="Search">
  <div id="storySearchResults"></div></span>
  <span id="focusChip" title="Clear focus">Focused slice ✕</span>
  <span id="flowCue">START <span class="arr">──▶</span> UI <span class="arr">──▶</span> BRIDGE <span class="arr">──▶</span> SERVICE <span class="arr">──▶</span> DATA <span class="arr">──▶</span> END</span>
  <span class="spacer"></span>
  <span id="counts"></span>
  <button id="layoutFlowBtn" class="active" title="Layered left-to-right flow columns">⇥ Flow layout</button>
  <button id="layoutForceBtn" title="Force-directed layout">✦ Force layout</button>
  <button id="relayoutBtn" title="Re-run layout">⟳ Re-layout</button>
 </div>
 <div id="stage" data-zoom="mid">
  <svg id="svg" aria-label="Node graph"></svg>
  <div id="chainStrip" aria-label="A to Z trace chain"></div>
  <div id="crumb"></div>
  <div id="zoomCtl">
   <button id="zoomIn" title="Zoom in (+)">+</button>
   <div id="zoomPct">100%</div>
   <button id="zoomOut" title="Zoom out (−)">−</button>
   <button id="fitBtn" class="wide" title="Fit graph to screen (0)">Fit</button>
   <button id="resetBtn" class="wide" title="Reset zoom to 100%">Reset</button>
  </div>
  <div id="legend"></div>
  <div id="minimapWrap"><canvas id="minimap" width="184" height="124"></canvas></div>
  <div id="storyboard" aria-label="Storyboard architecture journey"></div>
  <div id="flowOut"></div>
  <div id="detail"></div>
 </div>
</div>
<script>
"use strict";
const GRAPH=__GRAPH__;
const el=id=>document.getElementById(id);
const esc=s=>String(s==null?"":s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
const nodes=new Map(GRAPH.nodes.map(n=>[n.id,n]));
const out=new Map(),inc=new Map(),degree=new Map();
GRAPH.edges.forEach((e,i)=>{e._idx=i;
 if(!out.has(e.from))out.set(e.from,[]);out.get(e.from).push(e);
 if(!inc.has(e.to))inc.set(e.to,[]);inc.get(e.to).push(e);
 degree.set(e.from,(degree.get(e.from)||0)+1);degree.set(e.to,(degree.get(e.to)||0)+1);});
el("meta").textContent=(GRAPH.meta.stack||[]).join(", ")+" · "+GRAPH.meta.counts.nodes.toLocaleString()+
 " nodes · "+GRAPH.meta.counts.edges.toLocaleString()+" edges · schema "+(GRAPH.meta.schema_version||"?")+
 " · "+(GRAPH.meta.redaction_profile||"")+" output";

/* ---------- colours / icons ---------- */
const KIND_COLORS={file:"#5b8def",module:"#8b7cf6",rpc_method:"#c792ea",ipc_channel:"#38d6d0",
 http_route:"#4cc3ff",db_table:"#ff9d5c",db_connection:"#e07b39",db_access_unresolved:"#ff5d5d",
 contract_unresolved:"#ff5d5d",env_var:"#ffd479",event_topic:"#ff7ac3",docker_service:"#3fd68f",
 external:"#ff7a7a",port:"#7ee0c2",manifest:"#9db4dd",function:"#7f93b8",ansible_playbook:"#3fd68f",
 ansible_task:"#2fbf9b",ansible_role:"#2fbf9b",ansible_handler:"#2fbf9b",ansible_host:"#ffb020",
 ansible_var:"#ffd479",tf_resource:"#a78bfa",tf_module:"#a78bfa",tf_variable:"#ffd479",
 tf_output:"#ffb020",tf_data:"#8fa6cf",tf_backend:"#3fd68f",tf_provider:"#8b7cf6",tf_local:"#9db4dd",
 k8s_resource:"#4cc3ff",spring_controller:"#6ee7a0",spring_service:"#3fd68f",spring_repository:"#ff9d5c",
 spring_entity:"#ff9d5c",angular_component:"#ff7a7a",angular_service:"#ff9d9d",angular_route:"#4cc3ff",
 pulumi_resource:"#a78bfa",pulumi_output:"#ffb020",cdk_construct:"#a78bfa",cdk_output:"#ffb020"};
const KIND_ICONS={file:"F",module:"M",rpc_method:"R",ipc_channel:"I",http_route:"H",db_table:"D",
 db_connection:"D",db_access_unresolved:"?",contract_unresolved:"?",env_var:"E",event_topic:"◉",
 docker_service:"▣",external:"↗",port:"P",manifest:"≡",function:"ƒ",ansible_playbook:"A",
 ansible_task:"A",spring_controller:"S",angular_component:"A",tf_resource:"T",k8s_resource:"K"};
const kindColor=k=>KIND_COLORS[k]||"#9db4dd";
const kindIcon=k=>KIND_ICONS[k]||(k||"?").charAt(0).toUpperCase();
function edgeFamily(e){const r=e.relation;
 if(/rpc|contract|calls_unresolved/.test(r))return"rpc";
 if(/ipc/.test(r))return"ipc";
 if(/http/.test(r))return"http";
 if(/^db_|db_maps/.test(r))return"db";
 if(/event/.test(r))return"event";
 if(/import|contains|calls_function/.test(r))return"import";
 if(/spawn|container|defines_service|exposes|declares_entry|uses_image|ansible|tf_|k8s|pulumi|cdk|spring|angular/.test(r))return"deploy";
 if(/env/.test(r))return"env";
 return"other";}
const FAMILY_COLORS={rpc:"#c792ea",ipc:"#38d6d0",http:"#4cc3ff",db:"#ff9d5c",event:"#ff7ac3",
 import:"#5f7396",deploy:"#3fd68f",env:"#ffd479",other:"#7f93b8"};

/* ---------- state ---------- */
let view="overview",selectedId=null,hoverId=null,selectedEdge=null,focusId=null;
let layoutMode="flow";            // default: layered left-to-right flow columns
let trace=null;                   // {path:[ids],edges:[edgeIdx],label}
const FLOW_COLUMNS=[
 {key:"start",label:"START",x:-1050},{key:"ui",label:"UI",x:-700},
 {key:"bridge",label:"BRIDGE",x:-350},{key:"service",label:"SERVICE",x:0},
 {key:"data",label:"DATA",x:350},{key:"external",label:"EXTERNAL / END",x:700}];
function columnOf(n){
 if(n.start)return 0;
 if(n.layer==="external")return 5;
 if(n.end&&n.layer==="deployment")return 5;
 return{ui:1,bridge:2,service:3,data:4,deployment:3,test:1,start:0}[n.layer]??3;
}
/* rpc_handles is the exact reverse duplicate of rpc_handles_by (same evidence);
   showing both draws arrows both ways and kills flow readability — hide it. */
const flowEdges=GRAPH.edges.filter(e=>e.relation!=="contains"&&e.relation!=="rpc_handles");
const REL_W=e=>/rpc_calls|rpc_handles_by|ipc|http_calls|spawns/.test(e.relation)?60:
 /rpc_declares|db_accesses|db_connects|event|contract_dispatched/.test(e.relation)?42:
 /calls_unresolved|contract_maybe|db_access_unresolved|db_creates/.test(e.relation)?30:
 /imports/.test(e.relation)?6:18;
const excludedKinds=new Set();
const pos=new Map();           // id -> {x,y,vx,vy,fx,fy,r,ax}
let visNodes=[],visEdges=[],nodeEls=new Map(),edgeEls=new Map(),visNeighbours=new Map();
const transform={x:0,y:0,k:1};
let alpha=0,rafId=null;
const svg=el("svg"),stage=el("stage");
const hash=s=>{let h=2166136261;for(let i=0;i<s.length;i++){h^=s.charCodeAt(i);h=Math.imul(h,16777619);}return(h>>>0)/4294967295;};
const LAYER_X={start:-560,ui:-380,bridge:-140,service:90,data:350,external:540,deployment:250,test:-40};
function anchorX(n){if(n.start)return-580;if(n.end)return 560;return LAYER_X[n.layer]??0;}
function seed(n){
 const ax=anchorX(n),h1=hash(n.id),h2=hash(n.id+"#y");
 return{x:ax+(h1-.5)*260,y:(h2-.5)*760,vx:0,vy:0,fx:null,fy:null,ax,
  r:Math.min(21,7.5+Math.sqrt(degree.get(n.id)||0)*1.7)+(n.kind==="module"?3:0)};
}
function ensurePos(n){if(!pos.has(n.id))pos.set(n.id,seed(n));return pos.get(n.id);}

/* ---------- slice selection (bounded ~220) ---------- */
const KIND_W={module:55,docker_service:55,ipc_channel:55,http_route:55,manifest:45,
 contract_unresolved:30,rpc_method:22,db_table:16,event_topic:18,external:20,port:25,
 db_connection:20,db_access_unresolved:26,env_var:6,file:2,function:0};
function score(n){return(KIND_W[n.kind]||12)+(n.start?90:0)+(n.end?34:0)+Math.min(42,(degree.get(n.id)||0)*2);}
function computeVisible(){
 const lf=el("layerFilter").value,tests=el("showTests").checked,fns=el("showFunctions").checked;
 let eligible=GRAPH.nodes.filter(n=>(tests||n.layer!=="test")&&(fns||n.kind!=="function")&&
  !excludedKinds.has(n.kind)&&(!lf||n.layer===lf));
 if(el("tglUnresolved").checked){
  const keep=new Set();
  eligible.forEach(n=>{if(n.kind==="contract_unresolved"||n.kind==="db_access_unresolved"){
    keep.add(n.id);(inc.get(n.id)||[]).forEach(e=>keep.add(e.from));}});
  eligible=eligible.filter(n=>keep.has(n.id));
 }
 if(el("tglStartEnd").checked)eligible=eligible.filter(n=>n.start||n.end);
 if(view==="startend")eligible=eligible.filter(n=>n.start||n.end||
  ["rpc_method","ipc_channel","http_route","docker_service","module"].includes(n.kind));
 const eligIds=new Set(eligible.map(n=>n.id));
 /* CONNECTED slice: seeds (starts, or trace path, or focus) + best-first BFS
    downstream along flow edges. Every non-seed node enters via a tree edge
    from an already-shown node, so nothing floats disconnected. */
 let ns,treeEdges=new Set();
 if(focusId&&nodes.has(focusId)){
  const keep=new Set([focusId]);
  flowEdges.forEach(e=>{if(e.from===focusId||e.to===focusId){keep.add(e.from);keep.add(e.to);}});
  ns=[...keep].map(id=>nodes.get(id)).filter(Boolean)
   .sort((a,b)=>score(b)-score(a)).slice(0,220);
  if(!ns.some(n=>n.id===focusId))ns[ns.length-1]=nodes.get(focusId);
 }else{
  const seeds=trace?trace.path.filter(id=>nodes.has(id)):
   eligible.filter(n=>n.start).sort((a,b)=>score(b)-score(a)).map(n=>n.id);
  if(!seeds.length)seeds.push(...eligible.slice().sort((a,b)=>score(b)-score(a))
   .slice(0,12).map(n=>n.id));
  const chosen=new Map(),frontier=[],colCount={},kindCount={};
  const effPri=f=>{const n=nodes.get(f.id);if(!n)return f.pri;
   const cc=colCount[columnOf(n)]||0,kc=kindCount[n.kind]||0;
   return f.pri-Math.max(0,cc-30)*3.5-Math.max(0,kc-25)*2+
    (cc<12?45:cc<22?20:0);};
  const offer=(id,pri,via)=>{if(!eligIds.has(id)&&!(trace&&trace.path.includes(id)))return;
   if(chosen.has(id))return;frontier.push({id,pri,via});};
  seeds.forEach(id=>offer(id,1e9,null));
  if(trace)trace.edges.forEach(i=>treeEdges.add(i));
  while(frontier.length&&chosen.size<220){
   let bi=0,bp=effPri(frontier[0]);
   for(let i=1;i<frontier.length;i++){const ep=effPri(frontier[i]);
    if(ep>bp){bp=ep;bi=i;}}
   const cur=frontier.splice(bi,1)[0];
   if(chosen.has(cur.id))continue;
   chosen.set(cur.id,nodes.get(cur.id));
   {const cn=nodes.get(cur.id);
    colCount[columnOf(cn)]=(colCount[columnOf(cn)]||0)+1;
    kindCount[cn.kind]=(kindCount[cn.kind]||0)+1;}
   if(cur.via!=null)treeEdges.add(cur.via);
   (out.get(cur.id)||[]).forEach(e=>{
    if(e.relation==="contains"||e.relation==="rpc_handles")return;
    const t=nodes.get(e.to);if(!t||chosen.has(e.to))return;
    offer(e.to,score(t)+REL_W(e)+(t.end?25:0),e._idx);});
   if(trace)(inc.get(cur.id)||[]).forEach(e=>{   /* trace: also expand upstream */
    if(e.relation==="contains"||e.relation==="rpc_handles")return;
    const t=nodes.get(e.from);if(!t||chosen.has(e.from))return;
    offer(e.from,score(t)+REL_W(e)-20,e._idx);});
  }
  ns=[...chosen.values()].filter(Boolean);
 }
 if(selectedId&&nodes.has(selectedId)&&!ns.some(n=>n.id===selectedId)&&ns.length)
  ns[ns.length-1]=nodes.get(selectedId);
 const ids=new Set(ns.map(n=>n.id));
 let es=flowEdges.filter(e=>ids.has(e.from)&&ids.has(e.to));
 es.sort((a,b)=>((treeEdges.has(b._idx)?1:0)-(treeEdges.has(a._idx)?1:0))||
  (REL_W(b)-REL_W(a))||((b.confidence==="certain")-(a.confidence==="certain")));
 es=es.slice(0,900);
 /* drop truly isolated non-start nodes (no visible edge either way) */
 const linked=new Set();es.forEach(e=>{linked.add(e.from);linked.add(e.to);});
 ns=ns.filter(n=>n.start||linked.has(n.id)||(trace&&trace.path.includes(n.id))||n.id===focusId);
 const ids2=new Set(ns.map(n=>n.id));
 es=es.filter(e=>ids2.has(e.from)&&ids2.has(e.to));
 return{ns,es};
}

/* layered left-to-right flow layout: START | UI | BRIDGE | SERVICE | DATA | END */
let flowBounds={top:-420,bottom:420};
function flowLayout(){
 const cols=FLOW_COLUMNS.map(()=>[]);
 visNodes.forEach(n=>cols[columnOf(n)].push(n));
 const maxCol=Math.max(1,...cols.map(c=>c.length));
 const spacing=40,rows=Math.ceil(maxCol/2),height=rows*spacing;
 flowBounds={top:-height/2-86,bottom:height/2+70};
 cols.forEach((col,ci)=>{
  col.sort((a,b)=>(a.kind<b.kind?-1:a.kind>b.kind?1:0)||
   (degree.get(b.id)||0)-(degree.get(a.id)||0)||(a.name<b.name?-1:1));
  const colRows=Math.ceil(col.length/2);
  col.forEach((n,i)=>{const p=ensurePos(n);
   p.x=FLOW_COLUMNS[ci].x+((i%2)?64:-64);
   p.y=(Math.floor(i/2)-(colRows-1)/2)*spacing;
   p.vx=0;p.vy=0;p.fx=null;p.fy=null;p.ax=p.x;});});
}
function columnBandsSvg(){
 if(layoutMode!=="flow")return"";
 let s='<g id="columns">';
 FLOW_COLUMNS.forEach((c,i)=>{
  s+='<rect class="col-band" x="'+(c.x-148)+'" y="'+flowBounds.top+'" width="296" height="'+
   (flowBounds.bottom-flowBounds.top)+'" rx="18"/>'+
   '<text class="col-head" x="'+c.x+'" y="'+(flowBounds.top+34)+'">'+c.label+"</text>";
  if(i<FLOW_COLUMNS.length-1)
   s+='<text class="col-arrow" x="'+((c.x+FLOW_COLUMNS[i+1].x)/2)+'" y="'+
    (flowBounds.top+36)+'">──▶</text>';
 });
 return s+"</g>";
}

/* ---------- Architecture view (DEFAULT): ~25 group cards, A -> END ---------- */
let uiMode="storyboard";         // storyboard | architecture | drill | focus | trace | all
let drillGroupId=null;
const CARD_W=210,CARD_H=68,COL_DX=270,ROW_DY=92;
const archGroups=new Map();      // group id -> group node object
const archGroupOf=new Map();     // real node id -> group id
function archColumn(n){
 if(n.start)return 0;
 if(["env_var","external","port"].includes(n.kind)||n.layer==="external")return 5;
 if(n.kind.startsWith("db_"))return 4;
 return{ui:1,bridge:2,service:3,data:4,deployment:3,test:1,start:0}[n.layer]??3;
}
function prettyKind(k){return k.replace(/_/g," ").replace(/\b\w/g,c=>c.toUpperCase());}
function archLabel(n,col){
 const k=n.kind;
 if(col===0)return{file:"Entrypoint files",docker_service:"Docker services",
  external:"Container commands",ansible_playbook:"Ansible playbooks"}[k]||prettyKind(k);
 if(col===1)return (n.file||"").startsWith("src/renderer")?"Renderer UI files":
  k==="angular_component"?"Angular components":k==="angular_service"?"Angular services":"UI files / modules";
 if(col===2)return{rpc_method:"RPC contracts",contract_unresolved:"Unresolved contracts",
  ipc_channel:"IPC channels",http_route:"HTTP routes",event_topic:"Event topics"}[k]||"Bridge files";
 if(col===3){
  if(k==="file")return (n.language?prettyKind(n.language):"Service")+" service files";
  return{docker_service:"Docker services",manifest:"Manifests",module:"Service modules",
   spring_controller:"Spring controllers",spring_service:"Spring services",
   spring_repository:"Spring repositories",spring_entity:"JPA entities"}[k]||"Deployment / IaC";}
 if(col===4)return{db_table:"DB tables",db_connection:"DB connections",
  db_access_unresolved:"Unresolved DB access"}[k]||"Data";
 return{env_var:"Environment variables",external:"External systems",port:"Ports"}[k]||prettyKind(k);
}
function archEligible(n){
 const lf=el("layerFilter").value;
 return (el("showTests").checked||n.layer!=="test")&&
  (el("showFunctions").checked||n.kind!=="function")&&
  !excludedKinds.has(n.kind)&&(!lf||n.layer===lf)&&
  (!el("tglStartEnd").checked||n.start||n.end);
}
function buildArchitecture(){
 archGroups.clear();archGroupOf.clear();
 const byKey=new Map();
 GRAPH.nodes.forEach(n=>{if(!archEligible(n))return;
  const col=archColumn(n),label=archLabel(n,col),key=col+"|"+label;
  if(!byKey.has(key))byKey.set(key,{col,label,members:[]});
  byKey.get(key).members.push(n);});
 const groups=[...byKey.values()].map(g=>{
  g.members.sort((a,b)=>(degree.get(b.id)||0)-(degree.get(a.id)||0));
  const kinds={};g.members.forEach(m=>kinds[m.kind]=(kinds[m.kind]||0)+1);
  const domKind=Object.entries(kinds).sort((a,b)=>b[1]-a[1])[0][0];
  const node={id:"arch:"+g.col+":"+g.label,name:g.label,kind:domKind,
   layer:FLOW_COLUMNS[g.col].key,col:g.col,start:g.col===0,end:g.col===5,
   members:g.members.map(m=>m.id),count:g.members.length,
   examples:g.members.slice(0,3).map(m=>m.name),
   summary:g.members.length+" nodes grouped. Click to drill in.",
   file:"",line:0,language:""};
  archGroups.set(node.id,node);
  g.members.forEach(m=>archGroupOf.set(m.id,node.id));
  return node;});
 /* aggregated edges: dominant relation per ordered group pair, top 30,
    but every group keeps at least its strongest connection */
 const pairMap=new Map();
 flowEdges.forEach(e=>{
  const ga=archGroupOf.get(e.from),gb=archGroupOf.get(e.to);
  if(!ga||!gb||ga===gb)return;
  const key=ga+">"+gb;
  if(!pairMap.has(key))pairMap.set(key,{from:ga,to:gb,total:0,rels:{}});
  const p=pairMap.get(key);p.total++;p.rels[e.relation]=(p.rels[e.relation]||0)+1;});
 const pairs=[...pairMap.values()].map(p=>{
  const[rel,cnt]=Object.entries(p.rels).sort((a,b)=>b[1]-a[1])[0];
  return{from:p.from,to:p.to,relation:rel,relCount:cnt,total:p.total};})
  .sort((a,b)=>b.total-a.total);
 const chosen=new Map();
 pairs.slice(0,30).forEach(p=>chosen.set(p.from+">"+p.to,p));
 groups.forEach(g=>{
  if([...chosen.values()].some(p=>p.from===g.id||p.to===g.id))return;
  const best=pairs.find(p=>p.from===g.id||p.to===g.id);
  if(best)chosen.set(best.from+">"+best.to,best);});
 const edges=[...chosen.values()].map((p,i)=>({_idx:-1000-i,from:p.from,to:p.to,
  relation:p.relation,label:p.relation+" ×"+p.relCount,count:p.relCount,total:p.total,
  confidence:"certain",resolution_status:"resolved",observation_status:"static_only",
  evidence:p.total+" underlying edges aggregated ("+p.relation+" ×"+p.relCount+")",
  extractor:"architecture-aggregate",_agg:true}));
 return{ns:groups,es:edges};
}
function aggEdgeLabel(e){return e.label||e.relation;}
function cardPos(id,x,y){pos.set(id,{x,y,vx:0,vy:0,fx:null,fy:null,ax:x,r:34});}
function layoutArchitecture(ns){
 const cols=FLOW_COLUMNS.map(()=>[]);
 ns.forEach(n=>cols[n.col].push(n));
 const maxRows=Math.max(1,...cols.map(c=>c.length));
 flowBounds={top:-(maxRows*ROW_DY)/2-78,bottom:(maxRows*ROW_DY)/2+44};
 cols.forEach((col,ci)=>{
  col.sort((a,b)=>b.count-a.count||(a.name<b.name?-1:1));
  col.forEach((n,i)=>cardPos(n.id,(ci-2.5)*COL_DX,(i-(col.length-1)/2)*ROW_DY));});
}
function memberCards(ids,cap){
 return ids.map(id=>nodes.get(id)).filter(Boolean)
  .sort((a,b)=>(degree.get(b.id)||0)-(degree.get(a.id)||0)).slice(0,cap||42);
}
function realEdgesAmong(ids,cap){
 const set=new Set(ids);
 return flowEdges.filter(e=>set.has(e.from)&&set.has(e.to))
  .sort((a,b)=>REL_W(b)-REL_W(a)).slice(0,cap||60)
  .map(e=>Object.assign({},e,{label:e.relation}));
}
function buildDrill(){
 const g=archGroups.get(drillGroupId);
 if(!g)return buildArchitecture();
 const ns=memberCards(g.members,42);
 ns.forEach((n,i)=>cardPos(n.id,(i%3-1)*COL_DX,
  (Math.floor(i/3)-(Math.ceil(ns.length/3)-1)/2)*ROW_DY));
 return{ns,es:realEdgesAmong(ns.map(n=>n.id),60),group:g};
}
function buildFocus(){
 const center=nodes.get(focusId);if(!center)return buildArchitecture();
 const up=[...new Set((inc.get(focusId)||[]).map(e=>e.from))]
  .map(id=>nodes.get(id)).filter(Boolean)
  .sort((a,b)=>(degree.get(b.id)||0)-(degree.get(a.id)||0)).slice(0,7);
 const down=[...new Set((out.get(focusId)||[]).map(e=>e.to))]
  .map(id=>nodes.get(id)).filter(Boolean)
  .sort((a,b)=>(degree.get(b.id)||0)-(degree.get(a.id)||0)).slice(0,7);
 up.forEach((n,i)=>cardPos(n.id,-COL_DX,(i-(up.length-1)/2)*ROW_DY));
 cardPos(center.id,0,0);
 down.forEach((n,i)=>cardPos(n.id,COL_DX,(i-(down.length-1)/2)*ROW_DY));
 const ns=[...up,center,...down];
 const ids=new Set(ns.map(n=>n.id));
 const es=flowEdges.filter(e=>ids.has(e.from)&&ids.has(e.to)&&
   (e.from===focusId||e.to===focusId)).slice(0,40)
  .map(e=>Object.assign({},e,{label:e.relation}));
 return{ns,es};
}
function buildTraceCards(){
 const ns=trace.path.map(id=>nodes.get(id)).filter(Boolean);
 ns.forEach((n,i)=>cardPos(n.id,(i-(ns.length-1)/2)*COL_DX,0));
 const es=trace.edges.map(i=>GRAPH.edges[i]).filter(Boolean)
  .map(e=>Object.assign({},e,{label:e.relation}));
 return{ns,es};
}
function wrapTitle(name,maxChars){
 const words=String(name).split(/[\s_]+/),lines=[];let cur="";
 words.forEach(w=>{
  while(w.length>maxChars){if(cur){lines.push(cur);cur="";}
   lines.push(w.slice(0,maxChars));w=w.slice(maxChars);}
  if((cur+" "+w).trim().length>maxChars){if(cur)lines.push(cur);cur=w;}
  else cur=(cur+" "+w).trim();});
 if(cur)lines.push(cur);
 if(lines.length>2){lines.length=2;lines[1]=lines[1].slice(0,maxChars-1)+"…";}
 return lines.length?lines:[""];
}
function cardEdgeGeom(e,offset){
 const a=pos.get(e.from),b=pos.get(e.to);if(!a||!b)return{d:"",mx:0,my:0};
 const off=offset||0;
 if(Math.abs(b.x-a.x)<10){ /* same column: loop out to the right */
  const sx=a.x+CARD_W/2,sy=a.y,tx=b.x+CARD_W/2,ty=b.y,ox=sx+56+Math.abs(off);
  return{d:"M"+sx+" "+sy+" H"+ox+" V"+ty+" H"+(tx+18),
   mx:ox,my:(sy+ty)/2};}
 const fwd=b.x>a.x;
 const sx=a.x+(fwd?CARD_W/2:-CARD_W/2),sy=a.y;
 const tx=b.x+(fwd?-CARD_W/2:CARD_W/2)+(fwd?-18:18),ty=b.y;
 const mx=(sx+tx)/2+off;
 return{d:"M"+sx.toFixed(1)+" "+sy.toFixed(1)+" H"+mx.toFixed(1)+
   " V"+ty.toFixed(1)+" H"+tx.toFixed(1),mx,my:(sy+ty)/2};
}
function archBandsSvg(){
 let s='<g id="columns">';
 FLOW_COLUMNS.forEach((c,i)=>{const x=(i-2.5)*COL_DX;
  s+='<rect class="col-band" x="'+(x-126)+'" y="'+flowBounds.top+'" width="252" height="'+
   (flowBounds.bottom-flowBounds.top)+'" rx="18"/>'+
   '<text class="col-head" x="'+x+'" y="'+(flowBounds.top+36)+'">'+c.label+"</text>";
  if(i<FLOW_COLUMNS.length-1)
   s+='<text class="col-arrow" x="'+(x+COL_DX/2)+'" y="'+(flowBounds.top+38)+'">▶</text>';});
 return s+"</g>";
}

/* ---------- Storyboard (DEFAULT): one TYPED journey at a time ---------- */
/* Journey semantics (ChatGPT file critique 2026-12-14): imports must never
   masquerade as execution. Each journey type follows ONLY its own relation
   set; nothing is substituted from another type. */
let journeyIdx=0,customJourney=null,storyFocusId=null,journeyType=null,stepsExpanded=false;
const expandedBranches=new Set(),journeyCache=new Map(),journeyStartsCache=new Map();
const STAGE_NAMES=["START","UI","BRIDGE","SERVICE","DATA","END"];
const JOURNEY_TYPES={
 execution:{label:"Execution",pathLabel:"Static execution path",maxCards:7,
  relations:new Set(["rpc_calls","ipc_invokes","http_calls","http_calls_external","spawns",
   "rpc_declares","rpc_handles_by","ipc_handles_by"]),
  blurb:"Calls, spawns and proven dispatch transitions only — imports are never shown as execution.",
  empty:"no rpc_calls / ipc_invokes / http_calls / spawns edge (or proven dispatch transition) leaves this start"},
 dependency:{label:"Dependency",pathLabel:"Static dependency path",maxCards:9,
  relations:new Set(["imports"]),
  blurb:"Import edges only — a dependency path, not execution flow.",
  empty:"no imports edge leaves this start"},
 data:{label:"Data",pathLabel:"Static data path",maxCards:7,
  relations:new Set(["db_accesses","db_connects","db_creates","db_maps_model",
   "db_repository_access","event_refs","event_consumes"]),
  blurb:"DB and event edges only.",
  empty:"no DB/event edge leaves this start"},
 unresolved:{label:"Unresolved",pathLabel:"Static unresolved path",maxCards:7,
  relations:new Set(["calls_unresolved_contract","db_access_unresolved"]),
  blurb:"Ends at an unresolved contract — candidate handlers are dashed, not proven.",
  empty:"no unresolved-contract edge leaves this start"}};
const JOURNEY_TYPE_ORDER=["execution","dependency","data","unresolved"];
function edgeClassTag(e){
 const r=e.relation;
 if(r==="http_calls_external")
  return{text:"EXTERNAL call",cls:"external"};
 if(r==="rpc_calls"||r==="ipc_invokes"||r==="http_calls")
  return{text:"execution call",cls:""};
 if(r==="spawns")return{text:"process spawn",cls:""};
 if(r==="rpc_declares")
  return{text:"proven dispatch transition · declared contract",cls:"dispatch"};
 if(r==="rpc_handles_by")
  return{text:"proven dispatch transition · handler",cls:"dispatch"};
 if(r==="ipc_handles_by")
  return{text:"proven dispatch transition · handler",cls:"dispatch"};
 if(r==="imports")return{text:"dependency",cls:""};
 if(r.startsWith("db_")&&r!=="db_access_unresolved")
  return{text:"data · database",cls:""};
 if(r.startsWith("event_"))return{text:"data · event",cls:""};
 if(r==="calls_unresolved_contract"||r==="db_access_unresolved")
  return{text:"unresolved",cls:"unresolved"};
 if(r==="contract_maybe_handled_by")
  return{text:"candidate handler · not proven",cls:"candidate"};
 return{text:r,cls:""};
}
function isUnres(n){return n&&(n.kind==="contract_unresolved"||n.kind==="db_access_unresolved");}
function journeyValid(j,type){
 if(!j||!j.path||j.path.length<2)return false;
 if(type==="unresolved")return isUnres(nodes.get(j.path[j.path.length-1]));
 return true;
}
const outEdgeCache=new Map();
function journeyOutEdges(id,type){
 const key=type+"|"+id;
 if(outEdgeCache.has(key))return outEdgeCache.get(key);
 const rels=JOURNEY_TYPES[type].relations;
 const es=(out.get(id)||[]).filter(e=>rels.has(e.relation))
  .filter(e=>{const t=nodes.get(e.to);return t&&t.kind!=="function"&&t.layer!=="test";})
  .sort((a,b)=>REL_W(b)-REL_W(a)||score(nodes.get(b.to))-score(nodes.get(a.to))||
    (nodes.get(a.to).name<nodes.get(b.to).name?-1:1))
  .slice(0,type==="dependency"?10:7);
 outEdgeCache.set(key,es);return es;
}
function buildJourney(startId,type){
 type=type||journeyType||"dependency";
 const key=type+"|"+startId;
 if(journeyCache.has(key))return journeyCache.get(key);
 /* deterministic DFS over ONLY this type's relations; direction/relation/
    resolution preserved per edge; no fallback to mixed-relation traces */
 const maxCards=JOURNEY_TYPES[type].maxCards;
 let best=null,budget=9000;
 function evaluate(path,edges){
  if(path.length<2)return;
  const last=nodes.get(path[path.length-1]);
  if(type==="unresolved"&&!isUnres(last))return;
  let sc=Math.min(path.length,7)*16+Math.max(0,path.length-7)*4+
   edges.reduce((a,i)=>a+REL_W(GRAPH.edges[i])/10,0);
  if(last.end)sc+=55;
  if(isUnres(last))sc+=type==="unresolved"?80:45;
  if(!journeyOutEdges(last.id,type).length)sc+=25;   /* leaf of this type */
  if(path.length<3)sc-=18;
  for(let i=1;i<path.length;i++)
   sc+=Math.max(0,columnOf(nodes.get(path[i]))-columnOf(nodes.get(path[i-1])))*7;
  if(!best||sc>best.sc)best={path:path.slice(),edges:edges.slice(),sc};
 }
 function dfs(path,edges,visited){
  if(budget--<=0)return;
  evaluate(path,edges);
  const cur=nodes.get(path[path.length-1]);
  if(path.length>=maxCards||isUnres(cur)||cur.end)return;
  for(const e of journeyOutEdges(cur.id,type)){
   if(visited.has(e.to))continue;
   visited.add(e.to);path.push(e.to);edges.push(e._idx);
   dfs(path,edges,visited);
   path.pop();edges.pop();visited.delete(e.to);
   if(budget<=0)return;
  }
 }
 dfs([startId],[],new Set([startId]));
 const start=nodes.get(startId);
 const result=best?{label:start?start.name:startId,startId,type,
    path:best.path,edges:best.edges}:
   {label:start?start.name:startId,startId,type,path:[startId],edges:[]};
 result.valid=journeyValid(result,type);
 result.termination=journeyTermination(result,type,maxCards);
 journeyCache.set(key,result);
 return result;
}
function journeyTermination(j,type,maxCards){
 /* END is claimed ONLY when the terminal node is a proven end (n.end).
    Otherwise the path honestly ends at a leaf, the card limit, a cycle,
    or an unresolved contract — with the reason shown. */
 const last=j.path.length?nodes.get(j.path[j.path.length-1]):null;
 if(!last||j.path.length<2)
  return{kind:"none",label:"no "+type+" path",provenEnd:false,provenTerminal:false};
 if(isUnres(last))
  return{kind:"unresolved",label:"UNRESOLVED — no handler proven, path stops here",
   provenEnd:false,provenTerminal:true};
 if(last.end)
  return{kind:"end",label:"END — proven terminal",provenEnd:true,provenTerminal:true};
 const pathSet=new Set(j.path);
 const outs=journeyOutEdges(last.id,type);
 const continuing=outs.filter(e=>!pathSet.has(e.to));
 if(j.path.length>=maxCards&&continuing.length)
  return{kind:"limit",provenEnd:false,provenTerminal:false,
   label:"stopped at the "+maxCards+"-card journey limit — the "+type+
    " path continues beyond the shown cards, this is not an END"};
 if(outs.length&&!continuing.length)
  return{kind:"cycle",provenEnd:false,provenTerminal:false,
   label:"stopped — every continuing "+type+
    " edge cycles back into the shown path, this is not an END"};
 const leaf={dependency:"DEPENDENCY LEAF",data:"DATA LEAF",
  execution:"EXECUTION LEAF",unresolved:"UNRESOLVED"}[type]||"LEAF";
 return{kind:"leaf",provenEnd:false,provenTerminal:false,
  label:leaf+" — no continuing "+type+" edge in the static graph, not a proven END"};
}
function journeyStarts(type){
 type=type||journeyType||"dependency";
 if(journeyStartsCache.has(type))return journeyStartsCache.get(type);
 const starts=GRAPH.nodes.filter(n=>n.start).map(n=>{
   const j=buildJourney(n.id,type),last=nodes.get(j.path[j.path.length-1]);
   const q=(j.valid?1000:0)+Math.min(j.path.length,7)*50+
    (last&&last.end?200:isUnres(last)?120:0)+score(n);
   return{n,q};})
  .sort((a,b)=>b.q-a.q||(a.n.name<b.n.name?-1:1)).map(x=>x.n);
 journeyStartsCache.set(type,starts);
 return starts;
}
function bestJourney(type){
 const starts=journeyStarts(type);
 return starts.length?buildJourney(starts[0].id,type):null;
}
function pickDefaultJourneyType(){
 /* best execution if a real one exists (>=3 stages: call/transition through
    to a handler/terminal), else dependency, clearly labelled as such */
 const ex=bestJourney("execution");
 if(ex&&ex.valid&&ex.path.length>=3)return"execution";
 const dep=bestJourney("dependency");
 if(dep&&dep.valid)return"dependency";
 if(ex&&ex.valid)return"execution";
 const data=bestJourney("data");
 if(data&&data.valid)return"data";
 return"dependency";
}
function currentJourney(){
 if(!journeyType)journeyType=pickDefaultJourneyType();
 const starts=journeyStarts(journeyType);
 if(customJourney)return{journey:customJourney,starts,pos:-1};
 journeyIdx=Math.max(0,Math.min(journeyIdx,Math.max(0,starts.length-1)));
 const st=starts[journeyIdx];
 return{journey:st?buildJourney(st.id,journeyType):
   {label:"(no starts)",startId:"",type:journeyType,path:[],edges:[],valid:false},
  starts,pos:journeyIdx};
}
function stageLabel(n,i,total,type){
 const num=String(i+1).padStart(2,"0");
 if(i===0)return num+" · "+(n.start?"START":"ANCHOR");
 if(isUnres(n))return num+" · UNRESOLVED";
 if(i===total-1){
  if(n.end)return num+" · END";
  if(type==="dependency")return num+" · DEPENDENCY LEAF";
  if(type==="data")return num+" · DATA LEAF";
  if(type==="execution")return num+" · EXECUTION LEAF";
 }
 return num+" · "+STAGE_NAMES[columnOf(n)];
}
function branchSummary(nodeId,mainEdgeIdx,pathSet,type){
 const rels=JOURNEY_TYPES[type].relations;
 const alts=(out.get(nodeId)||[])
  .filter(e=>rels.has(e.relation)&&e._idx!==mainEdgeIdx)
  .sort((a,b)=>REL_W(b)-REL_W(a));
 const seen=new Set(),uniq=[];
 alts.forEach(e=>{if(!seen.has(e.to)){seen.add(e.to);uniq.push(e);}});
 if(!uniq.length)return"";
 const cycles=uniq.filter(e=>pathSet.has(e.to));
 let h='<div class="branch-box">';
 if(cycles.length)h+='<span class="cycle-marker">↺ cycle: '+
  cycles.map(e=>esc(nodes.get(e.to).name)).join(", ")+"</span> ";
 if(expandedBranches.has(nodeId)){
  h+=uniq.slice(0,3).map(e=>{const t=nodes.get(e.to);
   return'<button class="branch-chip" data-branch="'+esc(e.to)+'">⇢ '+
    esc(e.relation)+" → "+esc(t?t.name:e.to)+
    (pathSet.has(e.to)?' <span class="cycle-marker">↺</span>':"")+"</button>";}).join("");
  if(uniq.length>3)h+='<div class="small" style="color:#71809a">+'+(uniq.length-3)+
   ' more branches in inspector</div>';
  h+='<button class="branch-btn" data-branches="'+esc(nodeId)+'">hide branches</button>';
 }else{
  h+='<button class="branch-btn" data-branches="'+esc(nodeId)+'">+'+uniq.length+
   ' alternate branch'+(uniq.length>1?"es":"")+' — expand</button>';
 }
 return h+"</div>";
}
function candidateHandlers(terminalId){
 return (out.get(terminalId)||[])
  .filter(e=>e.relation==="contract_maybe_handled_by")
  .sort((a,b)=>score(nodes.get(b.to))-score(nodes.get(a.to))).slice(0,3);
}
function connectorHtml(e){
 const tag=edgeClassTag(e);
 const cand=e.resolution_status==="candidate"||
  e.resolution_status==="dynamic_registry";
 return '<div class="story-connector'+(cand?" is-candidate":"")+'">'+
  '<span class="arrow">▼</span><span class="rel">'+esc(e.relation)+"</span>"+
  '<span class="class-tag '+tag.cls+'">'+esc(tag.text)+"</span>"+
  (cand&&e.relation!=="contract_maybe_handled_by"?
   '<span class="class-tag candidate">'+esc(e.resolution_status)+
   " · not proven</span>":"")+"</div>";
}
function renderStoryboard(){
 const{journey,starts,pos}=currentJourney();
 const type=journeyType,cfg=JOURNEY_TYPES[type];
 const path=journey.path||[],pathSet=new Set(path),valid=journeyValid(journey,type);
 const unresolved=GRAPH.nodes.filter(n=>isUnres(n))
  .sort((a,b)=>(degree.get(b.id)||0)-(degree.get(a.id)||0));
 const pathCount=t=>journeyStarts(t)
  .filter(n=>buildJourney(n.id,t).valid).length;
 const provenCount=t=>journeyStarts(t).filter(n=>{
  const j=buildJourney(n.id,t);
  return j.valid&&j.termination&&j.termination.provenTerminal;}).length;
 let h='<div id="storyGrid"><nav id="storyOutline" aria-label="Journey outline">'+
  '<h3>'+esc(cfg.label)+' journeys ('+starts.length+' starts)</h3>'+
  starts.map((n,i)=>{const j=buildJourney(n.id,type);
   return '<button class="outline-item'+
   (!customJourney&&i===pos?" active":"")+'" data-journey="'+i+'">'+esc(n.name)+
   '<span class="k"> '+(j.valid?j.path.length+" stages · "+
     (j.termination?j.termination.kind.toUpperCase():""):
     "no "+type+" journey")+"</span></button>";}).join("")+
  '<h3>Unresolved ('+unresolved.length+')</h3>'+
  unresolved.slice(0,12).map(n=>'<button class="outline-item" data-outline-node="'+
   esc(n.id)+'">'+esc(n.name)+'<span class="k"> '+esc(n.kind)+"</span></button>").join("")+
  (unresolved.length>12?'<div class="small" style="color:#71809a">+'+
   (unresolved.length-12)+" more — search to navigate</div>":"")+"</nav>";
 h+='<section id="storyMain"><div id="journeyHead">'+
  "<h2>"+esc(journey.label)+"</h2>"+
  '<div class="sub"><span class="static-label">'+esc(cfg.pathLabel)+"</span> "+
  esc(cfg.blurb)+
  (valid&&journey.termination?
   ' <span class="static-label">Termination: '+
   esc(journey.termination.label)+"</span>":"")+
  " Click a card for evidence + branches in the inspector.</div>"+
  '<div class="journey-nav"><button id="journeyPrev">← Prev journey</button>'+
  '<span id="journeyPos">'+(customJourney?"Custom journey":
   "Journey "+(pos+1)+" of "+starts.length)+"</span>"+
  '<button id="journeyNext">Next journey →</button>'+
  '<select id="journeySelect" aria-label="Choose journey">'+
  starts.map((n,i)=>'<option value="'+i+'"'+
   (!customJourney&&i===pos?" selected":"")+">"+esc(n.name)+"</option>").join("")+
  "</select>"+
  (customJourney?'<button id="journeyClear">✕ Back to journeys</button>':"")+
  (valid&&path.length>7?'<button id="stepsToggle">'+
   (stepsExpanded?"Collapse middle steps":"Expand all "+path.length+" steps")+
   "</button>":"")+
  '<button id="outlineToggle">☰ Outline</button></div></div>';
 if(!valid){
  h+='<div class="journey-empty"><b>No '+esc(type)+' journey from '+
   esc(journey.label)+"</b> — "+esc(cfg.empty)+" in the static graph. "+
   (type==="execution"?
    "Imports are not substituted — switch to <b>Dependency</b> to see its import path.":
    "Nothing is substituted from another journey type.")+"</div>";
 }else{
  /* max 7 cards by default: longer dependency paths collapse the middle */
  let display=path.map((id,i)=>i);
  if(path.length>7&&!stepsExpanded)
   display=[0,1,2,-1,path.length-3,path.length-2,path.length-1];
  const hidden=path.length-6;
  display.forEach((i,di)=>{
   if(i===-1){
    const inE=GRAPH.edges[journey.edges[2]];
    const outE=GRAPH.edges[journey.edges[path.length-4]];
    if(inE)h+=connectorHtml(inE);
    h+='<div class="collapse-wrap"><button class="collapse-steps" '+
     'data-expand-steps="1">▼ +'+hidden+" "+esc(type)+
     " steps — expand</button></div>";
    if(outE)h+=connectorHtml(outE);
    return;
   }
   const id=path[i],n=nodes.get(id);if(!n)return;
   const unres=isUnres(n);
   const inEdge=i>0?GRAPH.edges[journey.edges[i-1]]:null;
   const cand=inEdge&&(inEdge.resolution_status==="candidate"||
    inEdge.resolution_status==="dynamic_registry");
   h+='<button class="story-card'+(n.start?" is-start":"")+
    (n.end&&!unres?" is-end":"")+(unres?" is-unresolved":"")+
    (cand?" is-candidate":"")+(id===selectedId?" sel":"")+
    '" data-story-node="'+esc(id)+'" id="story-'+
    esc(id.replace(/[^A-Za-z0-9_-]/g,"_"))+'">'+
    '<span class="stage-badge">'+esc(stageLabel(n,i,path.length,type))+"</span>"+
    '<div class="story-title">'+esc(n.name)+"</div>"+
    '<div class="story-sub">'+esc(prettyKind(n.kind))+" · "+esc(n.layer||"")+
    (unres?" · no handler proven — path stops here, not a fake END":"")+
    (cand?" · candidate — not proven":"")+"</div></button>";
   if(id===selectedId)
    h+=branchSummary(id,i<journey.edges.length?journey.edges[i]:null,pathSet,type);
   const next=display[di+1];
   if(next===i+1&&i<journey.edges.length){
    const e=GRAPH.edges[journey.edges[i]];
    if(e)h+=connectorHtml(e);
   }
  });
  if(type==="unresolved"){
   candidateHandlers(path[path.length-1]).forEach(e=>{
    const t=nodes.get(e.to);if(!t)return;
    h+=connectorHtml(e)+
     '<button class="story-card is-candidate'+(e.to===selectedId?" sel":"")+
     '" data-story-node="'+esc(e.to)+'">'+
     '<span class="stage-badge">CANDIDATE HANDLER · NOT PROVEN</span>'+
     '<div class="story-title">'+esc(t.name)+"</div>"+
     '<div class="story-sub">'+esc(prettyKind(t.kind))+" · "+esc(t.layer||"")+
     " · deterministic candidate only — click for evidence</div></button>";
   });
  }
 }
 h+="</section></div>";
 el("storyboard").innerHTML=h;
 el("journeyTypeBar").innerHTML=JOURNEY_TYPE_ORDER.map(t=>
  '<button data-journey-type="'+t+'"'+(t===type?' class="active"':"")+">"+
  JOURNEY_TYPES[t].label+" ("+pathCount(t)+" paths · "+
  provenCount(t)+" proven terminal)</button>").join("");
 el("counts").innerHTML="<b>Storyboard</b> · "+esc(cfg.label)+" · "+
  (customJourney?"custom journey":"Journey "+(pos+1)+" of "+starts.length)+
  (valid?" · <b>"+path.length+"</b> stages":" · no "+type+" journey")+
  " · "+esc(cfg.pathLabel.toLowerCase());
 stage.classList.remove("card-mode","tracing");
 const closeInspector=()=>el("detail").classList.remove("open");
 const go=i=>{customJourney=null;stepsExpanded=false;
  journeyIdx=((i%starts.length)+starts.length)%Math.max(1,starts.length);
  selectedId=null;closeInspector();renderStoryboard();
  el("storyboard").scrollTop=0;};
 el("journeyPrev").onclick=()=>go(pos-1);
 el("journeyNext").onclick=()=>go(pos+1);
 el("journeySelect").onchange=ev=>go(+ev.target.value);
 const jc=el("journeyClear");if(jc)jc.onclick=()=>{customJourney=null;
  stepsExpanded=false;selectedId=null;closeInspector();renderStoryboard();};
 const st=el("stepsToggle");if(st)st.onclick=()=>{
  stepsExpanded=!stepsExpanded;renderStoryboard();};
 el("outlineToggle").onclick=()=>{
  const grid=el("storyGrid"),hiddenNow=grid.classList.toggle("outline-hidden");
  el("outlineToggle").setAttribute("aria-expanded",String(!hiddenNow));};
 el("journeyTypeBar").querySelectorAll("[data-journey-type]").forEach(b=>
  b.onclick=()=>{journeyType=b.dataset.journeyType;customJourney=null;
   journeyIdx=0;stepsExpanded=false;selectedId=null;closeInspector();
   renderStoryboard();el("storyboard").scrollTop=0;});
 el("storyboard").querySelectorAll("[data-journey]").forEach(b=>
  b.onclick=()=>go(+b.dataset.journey));
 el("storyboard").querySelectorAll("[data-expand-steps]").forEach(b=>
  b.onclick=()=>{stepsExpanded=true;renderStoryboard();});
 el("storyboard").querySelectorAll("[data-story-node]").forEach(b=>
  b.onclick=()=>{selectNode(b.dataset.storyNode,false);renderStoryboard();});
 el("storyboard").querySelectorAll("[data-branches]").forEach(b=>
  b.onclick=()=>{const id=b.dataset.branches;
   expandedBranches.has(id)?expandedBranches.delete(id):expandedBranches.add(id);
   renderStoryboard();});
 el("storyboard").querySelectorAll("[data-branch],[data-outline-node]").forEach(b=>
  b.onclick=()=>gotoNode(b.dataset.branch||b.dataset.outlineNode));
 if(storyFocusId){
  const card=el("story-"+storyFocusId.replace(/[^A-Za-z0-9_-]/g,"_"));
  if(card)card.scrollIntoView({block:"center"});
  storyFocusId=null;
 }
}
function gotoStoryboardNode(id){
 if(!journeyType)journeyType=pickDefaultJourneyType();
 const types=[journeyType].concat(
  JOURNEY_TYPE_ORDER.filter(t=>t!==journeyType));
 for(const t of types){
  const starts=journeyStarts(t);
  for(let i=0;i<starts.length;i++){
   const j=buildJourney(starts[i].id,t);
   if(j.valid&&j.path.includes(id)){
    journeyType=t;customJourney=null;journeyIdx=i;
    const at=j.path.indexOf(id);
    stepsExpanded=j.path.length>7&&at>=3&&at<j.path.length-3;
    storyFocusId=id;setUiMode("storyboard");selectNode(id,false);return;
   }
  }
 }
 customJourney=buildJourney(id,journeyType);
 stepsExpanded=false;storyFocusId=id;
 setUiMode("storyboard");selectNode(id,false);
}
function renderCards(){
 const built=uiMode==="architecture"?buildArchitecture():
  uiMode==="drill"?buildDrill():uiMode==="focus"?buildFocus():buildTraceCards();
 const ns=built.ns,es=built.es;visNodes=ns;visEdges=es;
 if(uiMode==="architecture")layoutArchitecture(ns);
 visNeighbours=new Map(ns.map(n=>[n.id,new Set()]));
 es.forEach(e=>{visNeighbours.get(e.from)?.add(e.to);visNeighbours.get(e.to)?.add(e.from);});
 const tracePos=new Map(trace&&uiMode==="trace"?trace.path.map((id,i)=>[id,i]):[]);
 const pairSeen={};
 let s="<defs>"+Object.entries(FAMILY_COLORS).map(([f,c])=>
  '<marker id="arrow-'+f+'" viewBox="0 0 16 16" refX="13" refY="8" markerWidth="21" '+
  'markerHeight="21" markerUnits="userSpaceOnUse" orient="auto-start-reverse">'+
  '<path d="M0 0L16 8L0 16z" fill="'+c+'" stroke="#0a0f1c" stroke-width="1.2"/></marker>'+
  '<marker id="arrow-hi-'+f+'" viewBox="0 0 16 16" refX="13" refY="8" markerWidth="27" '+
  'markerHeight="27" markerUnits="userSpaceOnUse" orient="auto-start-reverse">'+
  '<path d="M0 0L16 8L0 16z" fill="#ffe066" stroke="#0a0f1c" stroke-width="1.2"/></marker>').join("")+"</defs>";
 s+='<g id="viewport">'+(uiMode==="architecture"?archBandsSvg():"")+'<g id="edges">';
 es.forEach(e=>{const fam=edgeFamily(e);
  const pk=e.from+">"+e.to;pairSeen[pk]=(pairSeen[pk]||0)+1;
  const off=((hash(pk)%5)-2)*11+(pairSeen[pk]-1)*16;
  e._off=off;const g=cardEdgeGeom(e,off);
  const label=aggEdgeLabel(e),lw=Math.max(52,label.length*7.4+18);
  s+='<g class="edge-g'+(uiMode==="trace"?" trace":"")+'" data-edge="'+e._idx+'" data-fam="'+fam+'">'+
   '<path class="edge-hit" d="'+g.d+'"/>'+
   '<path class="edge" stroke="'+FAMILY_COLORS[fam]+'" marker-end="url(#arrow-'+fam+')" d="'+g.d+'"/>'+
   '<path class="edge-flow" d="'+g.d+'"/>'+
   '<g class="edge-label" transform="translate('+g.mx.toFixed(1)+","+g.my.toFixed(1)+')">'+
   '<rect x="'+(-lw/2)+'" y="-12" width="'+lw+'" height="24" rx="12"/>'+
   "<text>"+esc(label)+"</text></g></g>";});
 s+='</g><g id="nodes">';
 ns.forEach(n=>{const p=pos.get(n.id),c=kindColor(n.kind);
  const isGroup=!!n.members;
  const unres=n.kind==="contract_unresolved"||n.kind==="db_access_unresolved"||
   (isGroup&&/Unresolved/.test(n.name));
  const lines=wrapTitle(n.name,23);
  const sub=isGroup?prettyKind(n.kind)+" · "+n.count+" nodes":
   prettyKind(n.kind)+(n.layer?" · "+n.layer:"");
  const ex=isGroup?(n.examples||[]).slice(0,2).join(" · "):(n.file||"");
  const badge=n.start?"START":n.end?"END":isGroup?String(n.count):"";
  const tIdx=tracePos.get(n.id);
  s+='<g class="node card'+(n.start?" is-start":"")+(n.end?" is-end":"")+
   (unres?" is-unresolved":"")+(tIdx!=null?" trace-node":"")+
   '" data-id="'+esc(n.id)+'" transform="translate('+p.x+","+p.y+')">'+
   "<title>"+esc(n.name)+" ("+esc(n.kind)+")"+(isGroup?" — click to drill in":"")+"</title>"+
   '<rect class="card-bg" x="'+(-CARD_W/2)+'" y="'+(-CARD_H/2)+'" width="'+CARD_W+
    '" height="'+CARD_H+'" rx="13"/>'+
   '<rect x="'+(-CARD_W/2)+'" y="'+(-CARD_H/2)+'" width="7" height="'+CARD_H+
    '" rx="3.5" fill="'+c+'"/>'+
   lines.map((ln,i)=>'<text class="card-title" x="'+(-CARD_W/2+17)+'" y="'+
     (lines.length>1?-12+i*19:-4)+'">'+esc(ln)+"</text>").join("")+
   '<text class="card-sub" x="'+(-CARD_W/2+17)+'" y="'+(lines.length>1?20:15)+'">'+
    esc(sub.length>34?sub.slice(0,33)+"…":sub)+"</text>"+
   (ex?'<text class="card-ex" x="'+(-CARD_W/2+17)+'" y="31">'+
     esc(ex.length>36?ex.slice(0,35)+"…":ex)+"</text>":"")+
   (badge?'<rect x="'+(CARD_W/2-52)+'" y="'+(-CARD_H/2+7)+'" width="45" height="18" rx="9" fill="'+
     (n.start?"#5ee38d":n.end?"#ffb020":"#31436e")+'"/>'+
     '<text class="card-badge-txt" x="'+(CARD_W/2-29.5)+'" y="'+(-CARD_H/2+20)+
     '"'+(n.start||n.end?"":' fill="#c9d7f2"')+">"+esc(badge)+"</text>":"")+
   (tIdx!=null?'<circle class="trace-num" cx="'+(-CARD_W/2)+'" cy="'+(-CARD_H/2)+'" r="14"/>'+
     '<text class="trace-num-txt" x="'+(-CARD_W/2)+'" y="'+(-CARD_H/2+5)+'">'+(tIdx+1)+"</text>":"")+
   "</g>";});
 s+="</g></g>";
 svg.innerHTML=s;
 nodeEls=new Map();edgeEls=new Map();
 svg.querySelectorAll(".node").forEach(g=>nodeEls.set(g.dataset.id,g));
 svg.querySelectorAll(".edge-g").forEach(g=>edgeEls.set(+g.dataset.edge,g));
 const modeLabel={architecture:"Architecture groups",drill:"Drill-down members",
  focus:"Neighborhood",trace:"A–Z trace"}[uiMode];
 el("counts").innerHTML="<b>"+modeLabel+"</b> · showing <b>"+ns.length+"</b> cards · <b>"+
  es.length+"</b> arrows (of "+GRAPH.meta.counts.nodes.toLocaleString()+" nodes / "+
  GRAPH.meta.counts.edges.toLocaleString()+" edges total)";
 stage.classList.add("card-mode");
 stage.classList.toggle("tracing",uiMode==="trace");
 el("layoutFlowBtn").style.display="none";el("layoutForceBtn").style.display="none";
 el("relayoutBtn").style.display="none";
 const crumb=el("crumb");
 if(uiMode==="drill"&&built.group){
  crumb.innerHTML="Architecture › <b>"+esc(built.group.name)+"</b> ("+built.group.count+
   " nodes, showing "+ns.length+")"+'<button id="crumbBack">← Architecture</button>';
  crumb.classList.add("open");el("crumbBack").onclick=()=>setUiMode("architecture");
 }else if(uiMode==="focus"){
  const c=nodes.get(focusId);
  crumb.innerHTML="Neighborhood of <b>"+esc(c?c.name:"")+"</b>"+
   '<button id="crumbBack">← Architecture</button>';
  crumb.classList.add("open");el("crumbBack").onclick=()=>setUiMode("architecture");
 }else crumb.classList.remove("open");
 el("focusChip").style.display="none";
 applyTransform();applyHighlight();drawMinimap();
}
function setUiMode(mode){
 uiMode=mode;
 document.body.classList.toggle("story-mode",mode==="storyboard");
 const top=mode==="storyboard"?"storyboard":
  mode==="all"||mode==="trace"?"explore":"system";
 document.querySelectorAll("[data-view]").forEach(b=>
  b.classList.toggle("active",b.dataset.view===top));
 render();setTimeout(fitView,40);
}

/* ---------- render (dense All-nodes view) ---------- */
function edgeGeom(e){
 const a=pos.get(e.from),b=pos.get(e.to);if(!a||!b)return{d:"",mx:0,my:0};
 const dx=b.x-a.x,dy=b.y-a.y,d=Math.max(1,Math.hypot(dx,dy));
 const ux=dx/d,uy=dy/d;
 const sx=a.x+ux*(a.r+2),sy=a.y+uy*(a.r+2);
 /* stop short of target so the BIG arrowhead sits visibly on the node rim */
 const tx=b.x-ux*(b.r+16),ty=b.y-uy*(b.r+16);
 const bend=Math.min(46,d*.13)*(hash(e.from+">"+e.to)>.5?1:-1);
 const cx=(sx+tx)/2-uy*bend,cy=(sy+ty)/2+ux*bend;
 return{d:"M"+sx.toFixed(1)+" "+sy.toFixed(1)+" Q"+cx.toFixed(1)+" "+cy.toFixed(1)+
   " "+tx.toFixed(1)+" "+ty.toFixed(1),
  mx:(.25*sx+.5*cx+.25*tx),my:(.25*sy+.5*cy+.25*ty)};
}
function edgePath(e){return edgeGeom(e).d;}
function render(reheat){
 if(uiMode==="storyboard"){renderStoryboard();return;}
 if(uiMode!=="all"){renderCards();return;}
 stage.classList.remove("card-mode");
 el("layoutFlowBtn").style.display="";el("layoutForceBtn").style.display="";
 el("relayoutBtn").style.display="";el("crumb").classList.remove("open");
 const{ns,es}=computeVisible();visNodes=ns;visEdges=es;
 ns.forEach(ensurePos);
 if(layoutMode==="flow")flowLayout();
 visNeighbours=new Map(ns.map(n=>[n.id,new Set()]));
 es.forEach(e=>{visNeighbours.get(e.from)?.add(e.to);visNeighbours.get(e.to)?.add(e.from);});
 const traceEdgeSet=new Set(trace?trace.edges:[]);
 const tracePos=new Map(trace?trace.path.map((id,i)=>[id,i]):[]);
 /* BIG filled arrowheads, sized in user units: visible at any default zoom */
 let s="<defs>"+Object.entries(FAMILY_COLORS).map(([f,c])=>
  '<marker id="arrow-'+f+'" viewBox="0 0 16 16" refX="13" refY="8" markerWidth="21" '+
  'markerHeight="21" markerUnits="userSpaceOnUse" orient="auto-start-reverse">'+
  '<path d="M0 0L16 8L0 16z" fill="'+c+'" stroke="#0a0f1c" stroke-width="1.2"/></marker>'+
  '<marker id="arrow-hi-'+f+'" viewBox="0 0 16 16" refX="13" refY="8" markerWidth="27" '+
  'markerHeight="27" markerUnits="userSpaceOnUse" orient="auto-start-reverse">'+
  '<path d="M0 0L16 8L0 16z" fill="#ffe066" stroke="#0a0f1c" stroke-width="1.2"/></marker>').join("")+"</defs>";
 s+='<g id="viewport">'+columnBandsSvg()+'<g id="edges">';
 es.forEach(e=>{const fam=edgeFamily(e),g=edgeGeom(e),isTrace=traceEdgeSet.has(e._idx);
  const cls="edge"+(e.confidence!=="certain"?" likely":"")+
   (e.resolution_status&&e.resolution_status!=="resolved"?" unres":"");
  const lw=Math.max(44,e.relation.length*6.4+14);
  s+='<g class="edge-g'+(isTrace?" trace":"")+'" data-edge="'+e._idx+'" data-fam="'+fam+'">'+
   '<path class="edge-hit" d="'+g.d+'"/>'+
   '<path class="'+cls+'" stroke="'+FAMILY_COLORS[fam]+'" marker-end="url(#arrow-'+
    (isTrace?"hi-":"")+fam+')" d="'+g.d+'"/>'+
   '<path class="edge-flow" d="'+g.d+'"/>'+
   '<g class="edge-label" transform="translate('+g.mx.toFixed(1)+","+g.my.toFixed(1)+')">'+
   '<rect x="'+(-lw/2)+'" y="-10" width="'+lw+'" height="20" rx="10"/>'+
   "<text>"+esc(e.relation)+"</text></g></g>";});
 s+='</g><g id="nodes">';
 ns.forEach(n=>{const p=pos.get(n.id),c=kindColor(n.kind);
  const unres=n.kind==="contract_unresolved"||n.kind==="db_access_unresolved";
  const label=n.name.length>30?n.name.slice(0,29)+"…":n.name;
  const tIdx=tracePos.get(n.id);
  s+='<g class="node'+(n.start?" is-start":"")+(n.end?" is-end":"")+(unres?" is-unresolved":"")+
   (tIdx!=null?" trace-node":"")+
   ((degree.get(n.id)||0)>=14?" hub":"")+'" data-id="'+esc(n.id)+'" transform="translate('+p.x+","+p.y+')">'+
   "<title>"+esc(n.name)+" ("+esc(n.kind)+")</title>"+
   '<circle class="halo" r="'+(p.r+5)+'"/>'+
   '<circle class="body" r="'+p.r+'" fill="'+c+'" fill-opacity="0.92" stroke="'+c+'"/>'+
   '<text class="icon" font-size="'+Math.max(9,p.r*.95)+'">'+esc(kindIcon(n.kind))+"</text>"+
   (n.start||n.end?'<circle cx="'+(p.r*.78)+'" cy="'+(-p.r*.78)+'" r="7" fill="'+(n.start?"#5ee38d":"#ffb020")+
     '" stroke="#0a0f1c" stroke-width="1.6"/><text class="badge-txt" x="'+(p.r*.78)+'" y="'+(-p.r*.78)+
     '" font-size="8.5">'+(n.start?"S":"E")+"</text>":"")+
   (tIdx!=null?'<circle class="trace-badge" cx="'+(-p.r*.85)+'" cy="'+(-p.r*.85)+'" r="10.5"/>'+
     '<text class="trace-badge-txt" x="'+(-p.r*.85)+'" y="'+(-p.r*.85)+'" font-size="11">'+
     (tIdx+1)+"</text>":"")+
   '<text class="nlabel" y="'+(p.r+14)+'">'+esc(label)+"</text></g>";});
 s+="</g></g>";
 svg.innerHTML=s;
 nodeEls=new Map();edgeEls=new Map();
 svg.querySelectorAll(".node").forEach(g=>nodeEls.set(g.dataset.id,g));
 svg.querySelectorAll(".edge-g").forEach(g=>edgeEls.set(+g.dataset.edge,g));
 el("counts").innerHTML="showing <b>"+ns.length+"</b>/"+GRAPH.meta.counts.nodes.toLocaleString()+
  " nodes · <b>"+es.length+"</b>/"+GRAPH.meta.counts.edges.toLocaleString()+" edges";
 el("focusChip").style.display=focusId?"inline-block":"none";
 stage.classList.toggle("tracing",!!trace);
 applyTransform();applyHighlight();
 if(layoutMode==="force"&&reheat!==false)startSim(view==="startend"?0.9:1);
 drawMinimap();
}
function updatePositions(){
 visNodes.forEach(n=>{const p=pos.get(n.id),g=nodeEls.get(n.id);
  if(p&&g)g.setAttribute("transform","translate("+p.x.toFixed(1)+","+p.y.toFixed(1)+")");});
 visEdges.forEach(e=>{const g=edgeEls.get(e._idx);if(!g)return;
  const geo=uiMode!=="all"?cardEdgeGeom(e,e._off||0):edgeGeom(e);
  g.children[0].setAttribute("d",geo.d);g.children[1].setAttribute("d",geo.d);
  g.children[2].setAttribute("d",geo.d);
  g.children[3].setAttribute("transform",
   "translate("+geo.mx.toFixed(1)+","+geo.my.toFixed(1)+")");});
}

/* ---------- force simulation (deterministic seed, settles) ---------- */
function startSim(a){alpha=Math.max(alpha,a||0.6);if(!rafId)rafId=requestAnimationFrame(tickForce);}
function tickForce(){
 rafId=null;
 const ns=visNodes,anchorK=view==="startend"?0.006:0.0016;
 for(let i=0;i<ns.length;i++){const a=pos.get(ns[i].id);
  for(let j=i+1;j<ns.length;j++){const b=pos.get(ns[j].id);
   let dx=a.x-b.x,dy=a.y-b.y;let d2=dx*dx+dy*dy;
   if(d2<1){dx=(hash(ns[i].id+ns[j].id)-.5)*4;dy=(hash(ns[j].id+ns[i].id)-.5)*4;d2=dx*dx+dy*dy+1;}
   const minD=a.r+b.r+16;
   let f=5200/d2;if(d2<minD*minD)f+= (minD-Math.sqrt(d2))*0.35;
   f=Math.min(f,3.2)*alpha;
   const d=Math.sqrt(d2),fx=dx/d*f,fy=dy/d*f;
   a.vx+=fx;a.vy+=fy;b.vx-=fx;b.vy-=fy;}}
 visEdges.forEach(e=>{const a=pos.get(e.from),b=pos.get(e.to);if(!a||!b)return;
  const dx=b.x-a.x,dy=b.y-a.y,d=Math.max(1,Math.hypot(dx,dy));
  const rest=96+a.r+b.r,f=(d-rest)*0.011*alpha,fx=dx/d*f,fy=dy/d*f;
  a.vx+=fx;a.vy+=fy;b.vx-=fx;b.vy-=fy;});
 ns.forEach(n=>{const p=pos.get(n.id);
  p.vx+=(p.ax-p.x)*anchorK*alpha;p.vy+=(0-p.y)*0.0016*alpha;
  if(p.fx!=null){p.x=p.fx;p.y=p.fy;p.vx=0;p.vy=0;}
  else{p.vx*=0.82;p.vy*=0.82;
   p.x+=Math.max(-14,Math.min(14,p.vx));p.y+=Math.max(-14,Math.min(14,p.vy));}
  const g=nodeEls.get(n.id);if(g)g.setAttribute("transform","translate("+p.x.toFixed(1)+","+p.y.toFixed(1)+")");});
 updatePositions();
 alpha*=0.965;
 if(alpha>0.004||dragNode)rafId=requestAnimationFrame(tickForce);
 else drawMinimap();
 if((tickForce.n=(tickForce.n||0)+1)%6===0)drawMinimap();
}

/* ---------- pan / zoom ---------- */
function applyTransform(){
 const vp=el("viewport");if(vp)vp.setAttribute("transform",
  "translate("+transform.x+","+transform.y+") scale("+transform.k+")");
 el("zoomPct").textContent=Math.round(transform.k*100)+"%";
 stage.dataset.zoom=transform.k<0.5?"far":transform.k<0.85?"mid":"near";
 svg.style.setProperty("--ls",(11/Math.pow(transform.k,0.35))+"px");
 svg.querySelectorAll(".nlabel").forEach(t=>t.setAttribute("font-size",11/Math.pow(transform.k,0.35)));
 const gs=26*transform.k;
 stage.style.backgroundSize=gs+"px "+gs+"px";
 stage.style.backgroundPosition=transform.x+"px "+transform.y+"px";
 drawMinimap();
}
function zoomAt(cx,cy,factor){ /* zoom-to-cursor */
 const wx=(cx-transform.x)/transform.k,wy=(cy-transform.y)/transform.k;
 transform.k=Math.max(0.05,Math.min(4.5,transform.k*factor));
 transform.x=cx-wx*transform.k;transform.y=cy-wy*transform.k;
 applyTransform();
}
function stageCenter(){const r=stage.getBoundingClientRect();return{x:r.width/2,y:r.height/2};}
function fitView(){
 if(uiMode==="storyboard"||!visNodes.length)return;
 let x0=1e9,y0=1e9,x1=-1e9,y1=-1e9;
 visNodes.forEach(n=>{const p=pos.get(n.id);if(!p)return;
  const hw=uiMode!=="all"?CARD_W/2+26:p.r+40,hh=uiMode!=="all"?CARD_H/2+30:p.r+34;
  x0=Math.min(x0,p.x-hw);x1=Math.max(x1,p.x+hw);
  y0=Math.min(y0,p.y-hh);y1=Math.max(y1,p.y+hh);});
 if(uiMode==="architecture"){y0=Math.min(y0,flowBounds.top);y1=Math.max(y1,flowBounds.bottom);}
 const r=stage.getBoundingClientRect();
 transform.k=Math.max(0.05,Math.min(2.2,Math.min(r.width/Math.max(1,x1-x0),r.height/Math.max(1,y1-y0))));
 transform.x=r.width/2-(x0+x1)/2*transform.k;
 transform.y=r.height/2-(y0+y1)/2*transform.k;
 applyTransform();
}
function resetView(){
 let cx=0,cy=0;visNodes.forEach(n=>{const p=pos.get(n.id);cx+=p.x;cy+=p.y;});
 if(visNodes.length){cx/=visNodes.length;cy/=visNodes.length;}
 const c=stageCenter();transform.k=1;transform.x=c.x-cx;transform.y=c.y-cy;applyTransform();
}
function zoomToNode(id,k){
 const p=pos.get(id);if(!p)return;const c=stageCenter();
 transform.k=Math.max(transform.k,k||1.15);
 transform.x=c.x-p.x*transform.k;transform.y=c.y-p.y*transform.k;applyTransform();
}
el("zoomIn").onclick=()=>{const c=stageCenter();zoomAt(c.x,c.y,1.3);};
el("zoomOut").onclick=()=>{const c=stageCenter();zoomAt(c.x,c.y,1/1.3);};
el("fitBtn").onclick=fitView;
el("resetBtn").onclick=resetView;
el("relayoutBtn").onclick=()=>{
 if(layoutMode==="force")visNodes.forEach(n=>pos.set(n.id,seed(n)));
 render();setTimeout(fitView,60);};
function setLayout(mode){
 layoutMode=mode;
 el("layoutFlowBtn").classList.toggle("active",mode==="flow");
 el("layoutForceBtn").classList.toggle("active",mode==="force");
 if(mode==="force")visNodes.forEach(n=>{const p=ensurePos(n);p.ax=anchorX(n);});
 render();setTimeout(fitView,60);
}
el("layoutFlowBtn").onclick=()=>setLayout("flow");
el("layoutForceBtn").onclick=()=>setLayout("force");
svg.addEventListener("wheel",ev=>{ev.preventDefault();
 const r=stage.getBoundingClientRect();
 zoomAt(ev.clientX-r.left,ev.clientY-r.top,Math.exp(-ev.deltaY*0.0016));
},{passive:false});

/* pointer: pan background / drag node / pinch */
const pointers=new Map();let dragNode=null,panStart=null,pinchStart=null,moved=0;
function stagePoint(ev){const r=stage.getBoundingClientRect();return{x:ev.clientX-r.left,y:ev.clientY-r.top};}
svg.addEventListener("pointerdown",ev=>{
 svg.setPointerCapture(ev.pointerId);
 const pt=stagePoint(ev);pointers.set(ev.pointerId,pt);moved=0;
 if(pointers.size===2){const[a,b]=[...pointers.values()];
  pinchStart={d:Math.hypot(a.x-b.x,a.y-b.y),k:transform.k,
   mx:(a.x+b.x)/2,my:(a.y+b.y)/2,tx:transform.x,ty:transform.y};
  dragNode=null;panStart=null;return;}
 const nodeG=ev.target.closest(".node"),edgeG=ev.target.closest(".edge-g");
 if(nodeG){dragNode=nodeG.dataset.id;const p=pos.get(dragNode);
  if(p){p.fx=p.x;p.fy=p.y;}svg.classList.add("dragging-node");
  selectNode(dragNode,false);if(layoutMode==="force")startSim(0.35);}
 else if(edgeG){selectEdge(visEdges.find(e=>e._idx===+edgeG.dataset.edge)||
   GRAPH.edges[+edgeG.dataset.edge]);panStart=null;}
 else{panStart={x:pt.x,y:pt.y,tx:transform.x,ty:transform.y};svg.classList.add("panning");}
});
svg.addEventListener("pointermove",ev=>{
 if(!pointers.has(ev.pointerId))return;
 const pt=stagePoint(ev),prev=pointers.get(ev.pointerId);
 moved+=Math.abs(pt.x-prev.x)+Math.abs(pt.y-prev.y);
 pointers.set(ev.pointerId,pt);
 if(pinchStart&&pointers.size===2){const[a,b]=[...pointers.values()];
  const d=Math.hypot(a.x-b.x,a.y-b.y),mx=(a.x+b.x)/2,my=(a.y+b.y)/2;
  transform.k=Math.max(0.05,Math.min(4.5,pinchStart.k*d/Math.max(1,pinchStart.d)));
  const wx=(pinchStart.mx-pinchStart.tx)/pinchStart.k,wy=(pinchStart.my-pinchStart.ty)/pinchStart.k;
  transform.x=mx-wx*transform.k;transform.y=my-wy*transform.k;applyTransform();return;}
 if(dragNode){const p=pos.get(dragNode);
  p.fx=(pt.x-transform.x)/transform.k;p.fy=(pt.y-transform.y)/transform.k;
  if(uiMode!=="all"||layoutMode==="flow"){p.x=p.fx;p.y=p.fy;updatePositions();drawMinimap();}
  else{alpha=Math.max(alpha,0.3);startSim(0.3);}}
 else if(panStart){transform.x=panStart.tx+(pt.x-panStart.x);
  transform.y=panStart.ty+(pt.y-panStart.y);applyTransform();}
});
function endPointer(ev){
 pointers.delete(ev.pointerId);
 if(pointers.size<2)pinchStart=null;
 if(dragNode){const p=pos.get(dragNode);if(p){p.fx=null;p.fy=null;}
  const wasDrag=dragNode;dragNode=null;
  svg.classList.remove("dragging-node");if(layoutMode==="force")startSim(0.25);
  if(moved<5&&archGroups.has(wasDrag)){drillGroupId=wasDrag;setUiMode("drill");}}
 else if(panStart){panStart=null;svg.classList.remove("panning");
  if(moved<4)clearSelection();}
}
svg.addEventListener("pointerup",endPointer);
svg.addEventListener("pointercancel",endPointer);
svg.addEventListener("pointerover",ev=>{
 const g=ev.target.closest(".node"),eg=ev.target.closest(".edge-g");
 hoverId=g?g.dataset.id:null;
 edgeEls.forEach((elx,idx)=>elx.classList.toggle("hov",!!eg&&idx===+eg.dataset.edge));
 applyHighlight();
});
svg.addEventListener("pointerleave",()=>{hoverId=null;applyHighlight();});

/* ---------- highlight / selection ---------- */
function applyHighlight(){
 const focus=hoverId||selectedId;
 const nb=focus?visNeighbours.get(focus):null;
 nodeEls.forEach((g,id)=>{
  g.classList.toggle("sel",id===selectedId);
  g.classList.toggle("hov",id===hoverId);
  g.classList.toggle("dim",!!focus&&id!==focus&&!(nb&&nb.has(id)));});
 const visByIdx=new Map(visEdges.map(e=>[e._idx,e]));
 edgeEls.forEach((g,idx)=>{const e=visByIdx.get(idx)||GRAPH.edges[idx];if(!e)return;
  const isSel=!!selectedEdge&&selectedEdge._idx===idx;
  g.classList.toggle("sel",isSel);
  g.classList.toggle("dim",!!focus&&e.from!==focus&&e.to!==focus);
  const hot=isSel||g.classList.contains("hov")||g.classList.contains("trace");
  g.children[1].setAttribute("marker-end",
   "url(#arrow-"+(hot?"hi-":"")+g.dataset.fam+")");});
}
function clearSelection(){selectedId=null;selectedEdge=null;hoverId=null;
 el("detail").classList.remove("open");applyHighlight();}
function edgeList(edges,dir){
 if(!edges||!edges.length)return'<div class="small">none</div>';
 return edges.slice(0,60).map(e=>{const other=nodes.get(dir==="out"?e.to:e.from);if(!other)return"";
  return'<div class="item" data-select="'+esc(other.id)+'">'+(dir==="out"?"→":"←")+
   ' <span class="rel">'+esc(e.relation)+"</span> "+esc(other.name)+
   ' <span class="badge">'+esc(e.confidence)+"</span>"+
   (e.resolution_status&&e.resolution_status!=="resolved"?
     '<span class="badge unres">'+esc(e.resolution_status)+"</span>":"")+
   '<br><span class="ev">'+esc(e.evidence)+"</span></div>";}).join("")+
  (edges.length>60?'<div class="small">… +'+(edges.length-60)+" more (cap 60)</div>":"");
}
/* ---------- node-click explain: how THIS node's connected flow works ----------
   Deterministic extractive explanation from real edges only, offline.
   LLM wording is available outside the HTML via MCP explain_pack / the
   Ollama explain adapter; nothing here calls a network or invents edges. */
let explainExpandedId=null;
const EXPLAIN_CLASS_ORDER={execution:0,data:1,unresolved:2,dependency:3,other:4};
function explainClass(e){
 const r=e.relation;
 if(r==="calls_unresolved_contract"||r==="db_access_unresolved"||
    r==="contract_maybe_handled_by")return"unresolved";
 if(JOURNEY_TYPES.execution.relations.has(r))return"execution";
 if(JOURNEY_TYPES.data.relations.has(r))return"data";
 if(r==="imports")return"dependency";
 return"other";
}
function explainEdges(id,dir){
 const raw=(dir==="in"?(inc.get(id)||[]):(out.get(id)||[]))
  .filter(e=>e.relation!=="contains"&&e.relation!=="rpc_handles"&&
             e.relation!=="ipc_handles")
  .filter(e=>nodes.has(dir==="in"?e.from:e.to));
 const seen=new Map();
 raw.forEach(e=>{const k=(dir==="in"?e.from:e.to)+"|"+e.relation;
  if(!seen.has(k))seen.set(k,e);});
 return[...seen.values()].sort((a,b)=>
  (EXPLAIN_CLASS_ORDER[explainClass(a)]-EXPLAIN_CLASS_ORDER[explainClass(b)])||
  (REL_W(b)-REL_W(a))||
  ((b.confidence==="certain")-(a.confidence==="certain"))||
  (nodes.get(dir==="in"?a.from:a.to).name<
   nodes.get(dir==="in"?b.from:b.to).name?-1:1));
}
function explainStepText(n,e,dir){
 const other=nodes.get(dir==="in"?e.from:e.to);
 const O='<span class="flow-jump" data-explain-select="'+esc(other.id)+'">'+
         esc(other.name)+"</span>";
 const r=e.relation;let s;
 if(dir==="in"){
  if(r==="rpc_calls"||r==="ipc_invokes"||r==="http_calls")
   s=O+" calls this via <b>"+esc(r)+"</b>";
  else if(r==="http_calls_external")
   s=O+" calls this external endpoint via <b>http_calls_external</b> (EXTERNAL call)";
  else if(r==="spawns")s=O+" spawns this process via <b>spawns</b>";
  else if(r==="rpc_declares")
   s="This contract is declared in "+O+" via <b>rpc_declares</b> (proven dispatch transition)";
  else if(r==="imports")
   s=O+" imports this via <b>imports</b> — dependency only, not execution";
  else if(r==="db_accesses"||r==="db_repository_access")
   s=O+" accesses this data via <b>"+esc(r)+"</b>";
  else if(r==="db_connects")
   s=O+" connects to this database via <b>db_connects</b> (connection-level, not table-level)";
  else if(r==="db_creates")s=O+" creates this table via <b>db_creates</b>";
  else if(r==="calls_unresolved_contract")
   s=O+' calls this, but the handler is <span class="flow-unknown">UNKNOWN / not proven</span> (<b>calls_unresolved_contract</b>)';
  else if(r==="contract_maybe_handled_by")
   s=O+' may be handled here — candidate only, <span class="flow-unknown">NOT proven</span> (<b>contract_maybe_handled_by</b>)';
  else s=O+" → this via <b>"+esc(r)+"</b>";
 }else{
  if(r==="rpc_handles_by"||r==="ipc_handles_by")
   s="This is handled by "+O+" via <b>"+esc(r)+"</b> (proven dispatch transition)";
  else if(r==="rpc_calls"||r==="ipc_invokes"||r==="http_calls")
   s="This calls "+O+" via <b>"+esc(r)+"</b>";
  else if(r==="http_calls_external")
   s="This calls external endpoint "+O+" via <b>http_calls_external</b> (EXTERNAL call, not an internal handler)";
  else if(r==="spawns")s="This spawns "+O+" via <b>spawns</b>";
  else if(r==="rpc_declares")
   s="This declares contract "+O+" via <b>rpc_declares</b> (proven dispatch transition)";
  else if(r==="imports")
   s="This imports "+O+" via <b>imports</b> — dependency only, not execution";
  else if(r==="db_accesses"||r==="db_repository_access")
   s="This accesses table/data "+O+" via <b>"+esc(r)+"</b>";
  else if(r==="db_connects")
   s="This connects to database "+O+" via <b>db_connects</b> (connection-level, not table-level)";
  else if(r==="db_creates")s="This creates table "+O+" via <b>db_creates</b>";
  else if(r==="db_maps_model")s="This maps to model/table "+O+" via <b>db_maps_model</b>";
  else if(r==="event_refs")s="This references event "+O+" via <b>event_refs</b>";
  else if(r==="event_consumes")s="This consumes event "+O+" via <b>event_consumes</b>";
  else if(r==="calls_unresolved_contract")
   s='This calls unresolved contract '+O+' — handler <span class="flow-unknown">UNKNOWN / not proven</span> (<b>calls_unresolved_contract</b>)';
  else if(r==="db_access_unresolved")
   s='This has unresolved DB access '+O+' — target table <span class="flow-unknown">UNKNOWN / not proven</span> (<b>db_access_unresolved</b>)';
  else if(r==="contract_maybe_handled_by")
   s='Candidate handler '+O+' — <span class="flow-unknown">NOT proven</span> (<b>contract_maybe_handled_by</b>)';
  else s="This → "+O+" via <b>"+esc(r)+"</b>";
 }
 return s+' <span class="ev">evidence '+esc(e.evidence||"")+
  " · "+esc(e.confidence||"")+
  (e.resolution_status&&e.resolution_status!=="resolved"?
   " · "+esc(e.resolution_status):"")+"</span>";
}
function buildNodeExplain(id){
 const n=nodes.get(id);if(!n)return"";
 const up=explainEdges(id,"in"),down=explainEdges(id,"out");
 const expanded=explainExpandedId===id;
 const cap=expanded?Infinity:8;
 const upShown=up.slice(0,cap),downShown=down.slice(0,cap);
 const chip=(e,dir)=>{const o=nodes.get(dir==="in"?e.from:e.to);
  return'<button class="flow-node" data-explain-select="'+esc(o.id)+'">'+
   esc(o.name)+' <span class="badge">'+esc(o.kind)+"</span></button>";};
 const arrow=r=>'<div class="flow-arrow">│<br>▼ '+esc(r)+"</div>";
 let diagram='<div class="flow-diagram">';
 if(!upShown.length)diagram+='<div class="small">No upstream connected nodes in graph.</div>';
 upShown.forEach(e=>{diagram+=chip(e,"in")+arrow(e.relation);});
 diagram+='<div class="flow-node this">▶ THIS NODE: '+esc(n.name)+
  ' <span class="badge">'+esc(n.kind)+"</span></div>";
 downShown.forEach(e=>{diagram+=arrow(e.relation)+chip(e,"out");});
 if(!downShown.length)diagram+='<div class="small" style="margin-top:6px">No downstream connected nodes in graph.</div>';
 diagram+="</div>";
 const groups=[["execution","Execution — calls / dispatch / spawn"],
  ["data","Data — database / events"],
  ["unresolved","Unresolved — UNKNOWN, not proven"],
  ["dependency","Dependency — imports only, not execution"],
  ["other","Other connections"]];
 const shown=upShown.map(e=>({e,dir:"in"})).concat(downShown.map(e=>({e,dir:"out"})));
 let steps="",num=0;
 groups.forEach(([cls,label])=>{
  const items=shown.filter(x=>explainClass(x.e)===cls);
  if(!items.length)return;
  steps+='<div class="flow-group">'+esc(label)+" ("+items.length+")</div>"+
   '<ol class="flow-steps" start="'+(num+1)+'">';
  items.forEach(x=>{num++;steps+="<li>"+explainStepText(n,x.e,x.dir)+"</li>";});
  steps+="</ol>";});
 const hidden=(up.length-upShown.length)+(down.length-downShown.length);
 return'<div class="flow-explain"><h4>How this flow works</h4>'+
  '<div class="small">'+up.length+" upstream connected · "+down.length+
  " downstream connected (showing top "+upShown.length+" + "+downShown.length+
  " by execution/data priority). Click any connected node to jump to it.</div>"+
  diagram+steps+
  (hidden>0?'<button class="flow-more" data-explain-more="1">+'+hidden+
    " more connected — expand</button>":"")+
  ((expanded&&(up.length>8||down.length>8))?
   '<button class="flow-more" data-explain-more="0">Show top 8 each</button>':"")+
  '<div class="small" style="margin-top:10px">Extractive explanation from graph '+
  "evidence only (offline, no LLM in this file). For LLM wording, use MCP "+
  "<b>explain_pack</b> or the local Ollama explain adapter.</div></div>";
}
function selectNode(id,zoom){
 selectedId=id;selectedEdge=null;
 if(archGroups.has(id)){selectGroup(archGroups.get(id));return;}
 const n=nodes.get(id);if(!n)return;
 const unres=n.kind==="contract_unresolved"||n.kind==="db_access_unresolved";
 const d=el("detail");
 d.innerHTML='<button id="detailClose" title="Close (Esc)">✕</button><h3>'+esc(n.name)+"</h3>"+
  '<span class="badge" style="background:'+kindColor(n.kind)+'33;color:'+kindColor(n.kind)+'">'+esc(n.kind)+"</span>"+
  '<span class="badge">'+esc(n.layer)+"</span>"+
  (n.language?'<span class="badge">'+esc(n.language)+"</span>":"")+
  (n.start?'<span class="badge start">START</span>':"")+(n.end?'<span class="badge end">END / leaf</span>':"")+
  (unres?'<span class="badge unres">UNRESOLVED</span>':"")+
  '<span class="badge">degree '+(degree.get(id)||0)+"</span>"+
  '<div class="small" style="margin-top:6px">'+esc(n.summary||"")+"</div>"+
  (n.file?'<div class="ev" style="margin-top:6px">'+esc(n.file)+":"+n.line+"</div>":"")+
  '<div class="detail-actions"><button data-action="trace" style="border-color:#ffe066;color:#ffe066;font-weight:700">▶ Trace A–Z</button>'+
  '<button data-action="expand">Expand neighborhood</button>'+
  '<button data-action="zoom">Zoom to node</button></div>'+
  buildNodeExplain(id)+
  "<h4>Upstream — who reaches this ("+(inc.get(id)||[]).length+")</h4>"+edgeList(inc.get(id),"in")+
  "<h4>Downstream — where this goes ("+(out.get(id)||[]).length+")</h4>"+edgeList(out.get(id),"out");
 d.classList.add("open");wireDetail();applyHighlight();
 if(zoom)zoomToNode(id);
}
function selectGroup(g){
 const d=el("detail");
 const memberItems=g.members.slice(0,40).map(id=>{const m=nodes.get(id);if(!m)return"";
  return'<div class="item" data-select="'+esc(m.id)+'">'+esc(m.name)+
   ' <span class="badge">'+esc(m.kind)+"</span>"+
   (m.file?'<br><span class="ev">'+esc(m.file)+":"+m.line+"</span>":"")+"</div>";}).join("");
 d.innerHTML='<button id="detailClose" title="Close (Esc)">✕</button><h3>'+esc(g.name)+"</h3>"+
  '<span class="badge">'+esc(g.kind)+'</span><span class="badge">'+g.count+" nodes</span>"+
  (g.start?'<span class="badge start">START</span>':"")+
  (g.end?'<span class="badge end">END / leaf</span>':"")+
  '<div class="small" style="margin-top:6px">Architecture group. Click the card (or Drill in) '+
  "to see its members as cards; click a member below for its neighborhood.</div>"+
  '<div class="detail-actions"><button data-action="drill" style="font-weight:700">Drill in ▸</button></div>'+
  "<h4>Top members ("+Math.min(40,g.count)+" of "+g.count+")</h4>"+memberItems;
 d.classList.add("open");wireDetail();applyHighlight();
}
function selectEdge(e){
 if(!e)return;selectedEdge=e;selectedId=null;
 const a=nodes.get(e.from)||archGroups.get(e.from),
       b=nodes.get(e.to)||archGroups.get(e.to),d=el("detail");
 d.innerHTML='<button id="detailClose" title="Close (Esc)">✕</button><h3><span class="rel" style="color:#8fc3ff;font-family:ui-monospace,monospace">'+esc(e.relation)+"</span></h3>"+
  '<div class="item" data-select="'+esc(e.from)+'">← '+esc(a?a.name:e.from)+"</div>"+
  '<div class="item" data-select="'+esc(e.to)+'">→ '+esc(b?b.name:e.to)+"</div>"+
  '<div style="margin-top:8px"><span class="badge">'+esc(e.confidence)+"</span>"+
  '<span class="badge">'+esc(e.resolution_status||"resolved")+"</span>"+
  '<span class="badge">'+esc(e.observation_status||"static_only")+"</span></div>"+
  '<h4>Evidence</h4><div class="ev">'+esc(e.evidence)+"</div>"+
  '<div class="small" style="margin-top:6px">extractor: '+esc(e.extractor||"")+
  (e.rule_id?" · rule: "+esc(e.rule_id):"")+"</div>";
 d.classList.add("open");wireDetail();applyHighlight();
}
function wireDetail(){
 const c=el("detailClose");if(c)c.onclick=clearSelection;
 el("detail").querySelectorAll("[data-select]").forEach(x=>x.onclick=()=>{
  if(archGroups.has(x.dataset.select)){drillGroupId=x.dataset.select;setUiMode("drill");}
  else gotoNode(x.dataset.select);});
 el("detail").querySelectorAll("[data-explain-select]").forEach(x=>x.onclick=()=>{
  explainExpandedId=null;selectNode(x.dataset.explainSelect,false);});
 el("detail").querySelectorAll("[data-explain-more]").forEach(x=>x.onclick=()=>{
  explainExpandedId=x.dataset.explainMore==="1"?selectedId:null;
  if(selectedId)selectNode(selectedId,false);});
 el("detail").querySelectorAll("[data-action]").forEach(x=>x.onclick=()=>{
  if(x.dataset.action==="trace"&&selectedId){
   const t=buildTraceThrough(selectedId);
   activateTrace(t.path,t.edges,nodes.get(selectedId).name);}
  if(x.dataset.action==="drill"&&selectedId&&archGroups.has(selectedId)){
   drillGroupId=selectedId;setUiMode("drill");}
  if(x.dataset.action==="expand"&&selectedId){exitTrace(false);focusId=selectedId;
   setUiMode("focus");}
  if(x.dataset.action==="zoom"&&selectedId)zoomToNode(selectedId,1.3);});
}
function gotoNode(id){
 el("flowOut").style.display="none";
 if(archGroups.has(id)){drillGroupId=id;setUiMode("drill");return;}
 trace=null;el("chainStrip").classList.remove("open");
 gotoStoryboardNode(id);
}
el("focusChip").onclick=()=>{focusId=null;setUiMode("architecture");};
el("sideToggle").onclick=()=>{el("side").classList.toggle("collapsed");
 setTimeout(fitView,40);};

/* ---------- search ---------- */
const searchEl=el("search"),resultsEl=el("searchResults");
function searchHits(q){
 q=q.toLowerCase();
 return GRAPH.nodes.filter(n=>n.name.toLowerCase().includes(q)||
   (n.file||"").toLowerCase().includes(q))
  .sort((a,b)=>score(b)-score(a)).slice(0,12);
}
searchEl.addEventListener("input",()=>{
 const q=searchEl.value.trim();
 if(q.length<2){resultsEl.style.display="none";return;}
 const hits=searchHits(q);
 resultsEl.innerHTML=hits.map(n=>'<div class="sr-item" data-select="'+esc(n.id)+'">'+
  '<span style="color:'+kindColor(n.kind)+'">●</span> '+esc(n.name)+
  '<span class="k">'+esc(n.kind)+"</span></div>").join("")||
  '<div class="sr-item">no match</div>';
 resultsEl.style.display="flex";
 resultsEl.querySelectorAll("[data-select]").forEach(x=>x.onclick=()=>{
  resultsEl.style.display="none";gotoNode(x.dataset.select);});
});
searchEl.addEventListener("keydown",ev=>{
 if(ev.key==="Enter"){const hits=searchHits(searchEl.value.trim());
  if(hits.length){resultsEl.style.display="none";gotoNode(hits[0].id);}}
 if(ev.key==="Escape"){resultsEl.style.display="none";searchEl.blur();}
});
/* storyboard header search (sidebar #side is hidden in story mode;
   the sidebar search above remains for System Map / Explore) */
const storySearchEl=el("storySearch"),storyResultsEl=el("storySearchResults");
storySearchEl.addEventListener("input",()=>{
 const q=storySearchEl.value.trim();
 if(q.length<2){storyResultsEl.style.display="none";return;}
 const hits=searchHits(q);
 storyResultsEl.innerHTML=hits.map(n=>'<div class="sr-item" data-select="'+esc(n.id)+'">'+
  '<span style="color:'+kindColor(n.kind)+'">●</span> '+esc(n.name)+
  '<span class="k">'+esc(n.kind)+"</span></div>").join("")||
  '<div class="sr-item">no match</div>';
 storyResultsEl.style.display="flex";
 storyResultsEl.querySelectorAll("[data-select]").forEach(x=>x.onclick=()=>{
  storyResultsEl.style.display="none";gotoNode(x.dataset.select);});
});
storySearchEl.addEventListener("keydown",ev=>{
 if(ev.key==="Enter"){const hits=searchHits(storySearchEl.value.trim());
  if(hits.length){storyResultsEl.style.display="none";gotoNode(hits[0].id);}}
 if(ev.key==="Escape"){storyResultsEl.style.display="none";storySearchEl.blur();}
});

/* ---------- filters ---------- */
const kindCounts=new Map();
GRAPH.nodes.forEach(n=>kindCounts.set(n.kind,(kindCounts.get(n.kind)||0)+1));
el("kindChips").innerHTML=[...kindCounts.entries()].sort((a,b)=>b[1]-a[1]).map(([k,c])=>
 '<span class="chip" data-kind="'+esc(k)+'"><span class="dot" style="background:'+kindColor(k)+
 '"></span>'+esc(k)+' <span class="cnt">'+c+"</span></span>").join("");
el("kindChips").querySelectorAll(".chip").forEach(ch=>ch.onclick=()=>{
 const k=ch.dataset.kind;
 if(excludedKinds.has(k)){excludedKinds.delete(k);ch.classList.remove("off");}
 else{excludedKinds.add(k);ch.classList.add("off");}
 render();});
[...new Set(GRAPH.nodes.map(n=>n.layer))].sort().forEach(l=>{
 const o=document.createElement("option");o.value=l;o.textContent=l;el("layerFilter").appendChild(o);});
["layerFilter","showTests","showFunctions","tglUnresolved","tglStartEnd"].forEach(id=>
 el(id).addEventListener("change",()=>render()));
el("tglLabels").addEventListener("change",()=>
 stage.classList.toggle("labels-off",!el("tglLabels").checked));
el("tglEdgeLabels").addEventListener("change",()=>
 stage.classList.toggle("edge-labels-all",el("tglEdgeLabels").checked));

/* ---------- legend ---------- */
el("legend").innerHTML=
 '<b style="color:#e8eefc">━▶ arrow = direction of call / data flow</b><br>'+
 'Architecture cards group many nodes — click a card to drill in<br>'+
 '<span style="color:#fff">• • •</span> moving dots flow source → target<br>'+
 '<span class="sw" style="background:#5ee38d"></span>START (entrypoint, left)<br>'+
 '<span class="sw" style="background:#ffb020"></span>END / leaf (right)<br>'+
 '<span class="sw" style="background:transparent;border:2px dashed #ff5d5d"></span>unresolved contract<br>'+
 Object.entries(FAMILY_COLORS).slice(0,6).map(([f,c])=>
  '<span class="ln" style="border-color:'+c+'"></span>'+f).join("<br>");

/* ---------- minimap ---------- */
const mm=el("minimap"),mmCtx=mm.getContext("2d");let mmBox=null;
function drawMinimap(){
 if(!visNodes.length)return;
 let x0=1e9,y0=1e9,x1=-1e9,y1=-1e9;
 visNodes.forEach(n=>{const p=pos.get(n.id);if(!p)return;
  x0=Math.min(x0,p.x);x1=Math.max(x1,p.x);y0=Math.min(y0,p.y);y1=Math.max(y1,p.y);});
 const pad=60;x0-=pad;y0-=pad;x1+=pad;y1+=pad;
 const s=Math.min(mm.width/Math.max(1,x1-x0),mm.height/Math.max(1,y1-y0));
 mmBox={x0,y0,s,ox:(mm.width-(x1-x0)*s)/2,oy:(mm.height-(y1-y0)*s)/2};
 mmCtx.clearRect(0,0,mm.width,mm.height);
 mmCtx.fillStyle="#0d1426";mmCtx.fillRect(0,0,mm.width,mm.height);
 visNodes.forEach(n=>{const p=pos.get(n.id);if(!p)return;
  mmCtx.fillStyle=n.id===selectedId?"#ffffff":kindColor(n.kind);
  mmCtx.beginPath();
  mmCtx.arc(mmBox.ox+(p.x-x0)*s,mmBox.oy+(p.y-y0)*s,n.id===selectedId?3:2,0,7);mmCtx.fill();});
 const r=stage.getBoundingClientRect();
 const vx=(-transform.x)/transform.k,vy=(-transform.y)/transform.k;
 mmCtx.strokeStyle="#8fc3ff";mmCtx.lineWidth=1.2;
 mmCtx.strokeRect(mmBox.ox+(vx-x0)*s,mmBox.oy+(vy-y0)*s,
  r.width/transform.k*s,r.height/transform.k*s);
}
mm.addEventListener("pointerdown",ev=>{
 if(!mmBox)return;const r=mm.getBoundingClientRect();
 const wx=mmBox.x0+(ev.clientX-r.left-mmBox.ox)/mmBox.s;
 const wy=mmBox.y0+(ev.clientY-r.top-mmBox.oy)/mmBox.s;
 const c=stageCenter();transform.x=c.x-wx*transform.k;transform.y=c.y-wy*transform.k;
 applyTransform();
});

/* ---------- A-Z flow trace: numbered path + chain strip ---------- */
function bfsPath(id,pred,dir,maxDepth){
 /* shortest flow path: dir "up" = predNode -> ... -> id ; "down" = id -> ... -> predNode */
 const prev=new Map([[id,null]]),depth=new Map([[id,0]]),q=[id];let found=null,farthest=id;
 while(q.length&&prev.size<4000){
  const cur=q.shift(),d=depth.get(cur);
  if(cur!==id&&pred(nodes.get(cur))){found=cur;break;}
  if(d>=(maxDepth||7))continue;
  const edges=(dir==="up"?(inc.get(cur)||[]):(out.get(cur)||[]))
   .filter(e=>e.relation!=="contains"&&e.relation!=="rpc_handles")
   .sort((a,b)=>REL_W(b)-REL_W(a));
  for(const e of edges){const nx=dir==="up"?e.from:e.to;
   if(prev.has(nx)||!nodes.has(nx))continue;
   prev.set(nx,{from:cur,edge:e});depth.set(nx,d+1);q.push(nx);
   if(depth.get(farthest)<d+1)farthest=nx;}
 }
 const target=found||farthest;
 if(target===id)return{path:[id],edges:[]};
 const path=[target],edges=[];let cur=target;
 while(cur!==id){const step=prev.get(cur);if(!step)break;
  edges.push(step.edge._idx);cur=step.from;path.push(cur);}
 path.reverse();edges.reverse();
 if(dir==="up"){path.reverse();edges.reverse();}
 return{path,edges};
}
function buildTraceThrough(id){
 const up=bfsPath(id,n=>n&&n.start,"up",7);
 const down=bfsPath(id,n=>n&&n.end,"down",7);
 const path=up.path.concat(down.path.slice(1));
 const edges=up.edges.concat(down.edges);
 return{path,edges};
}
function activateTrace(path,edges,label){
 if(!path||path.length<2)return;
 trace={path,edges,label:label||""};focusId=null;
 renderChain();setUiMode("trace");
}
function exitTrace(rerender){
 trace=null;el("chainStrip").classList.remove("open");el("chainStrip").innerHTML="";
 stage.classList.remove("tracing");
 if(rerender!==false)setUiMode("architecture");
 else if(uiMode==="trace")uiMode="architecture";
}
function renderChain(){
 const cs=el("chainStrip");if(!trace){cs.classList.remove("open");return;}
 let h='<span style="color:#ffe066;font-weight:800;margin-right:9px">A–Z FLOW</span>';
 trace.path.forEach((id,i)=>{const n=nodes.get(id);if(!n)return;
  const nm=n.name.length>34?n.name.slice(0,33)+"…":n.name;
  h+='<button class="chip-node" data-chip="'+esc(id)+'" title="'+esc(n.name)+' ('+esc(n.kind)+')">'+
   '<span class="num">'+(i+1)+"</span>"+esc(nm)+
   (n.start?' <span style="color:#5ee38d">START</span>':"")+
   (n.end?' <span style="color:#ffb020">END</span>':"")+"</button>";
  if(i<trace.edges.length){const e=GRAPH.edges[trace.edges[i]];
   h+='<span class="chip-rel"> '+esc(e?e.relation:"")+'</span>'+
      '<span class="chip-arrow">──▶</span>';}
 });
 h+='<button id="exitTrace">✕ Exit trace</button>';
 cs.innerHTML=h;cs.classList.add("open");
 cs.querySelectorAll("[data-chip]").forEach(b=>b.onclick=()=>{
  selectNode(b.dataset.chip,false);zoomToNode(b.dataset.chip,1.1);});
 el("exitTrace").onclick=()=>exitTrace(true);
}
/* preset flows computed from the graph: top contracts with caller + downstream */
function presetFlows(){
 const cands=GRAPH.nodes.filter(n=>
   ["rpc_method","ipc_channel","http_route","event_topic"].includes(n.kind)&&
   (inc.get(n.id)||[]).length&&(out.get(n.id)||[]).length)
  .sort((a,b)=>(degree.get(b.id)||0)-(degree.get(a.id)||0));
 const seen=new Set(),presets=[];
 for(const c of cands){
  if(presets.length>=6)break;
  const key=c.name.split(".")[0];if(seen.has(key))continue;
  const t=buildTraceThrough(c.id);
  if(t.path.length<4)continue;
  if(!nodes.get(t.path[0]).start&&!nodes.get(t.path[t.path.length-1]).end)continue;
  seen.add(key);presets.push({label:c.name,path:t.path,edges:t.edges});
 }
 if(!presets.length){ /* fallback: first start -> end path */
  const st=GRAPH.nodes.find(n=>n.start);
  if(st){const t=buildTraceThrough(st.id);
   if(t.path.length>=2)presets.push({label:"start → end",path:t.path,edges:t.edges});}
 }
 return presets;
}
const PRESETS=presetFlows();
el("flowBtns").innerHTML=PRESETS.map((p,i)=>
 '<button data-preset="'+i+'">▶ '+esc(p.label)+"</button>").join("")||
 '<div class="small">no complete flow found</div>';
el("flowBtns").querySelectorAll("[data-preset]").forEach(b=>b.onclick=()=>{
 const p=PRESETS[+b.dataset.preset];activateTrace(p.path,p.edges,p.label);});
document.querySelectorAll("[data-view]").forEach(b=>b.onclick=()=>{
 el("flowOut").style.display="none";
 if(b.dataset.view==="explore"){exitTrace(false);view="overview";setUiMode("all");}
 else if(b.dataset.view==="system"){exitTrace(false);focusId=null;setUiMode("architecture");}
 else{exitTrace(false);focusId=null;setUiMode("storyboard");}});

/* ---------- keyboard ---------- */
document.addEventListener("keydown",ev=>{
 const t=ev.target;
 if(t&&(t.tagName==="INPUT"||t.tagName==="SELECT"||t.tagName==="TEXTAREA")){
  if(ev.key==="Escape")t.blur();return;}
 const c=stageCenter();
 if(ev.key==="+"||ev.key==="=")zoomAt(c.x,c.y,1.3);
 else if(ev.key==="-"||ev.key==="_")zoomAt(c.x,c.y,1/1.3);
 else if(ev.key==="0")fitView();
 else if(ev.key==="Escape"){if(trace)exitTrace(true);clearSelection();
  el("flowOut").style.display="none";}
});
window.addEventListener("resize",()=>{applyTransform();});

/* ---------- init ---------- */
document.body.classList.add("story-mode");
journeyType=pickDefaultJourneyType();
render();
fitView();
</script></body></html>"""

def write_outputs(graph, outdir, source_note=""):
    outdir = Path(outdir); outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "graph.json").write_text(json.dumps(graph, indent=1), encoding="utf-8")
    (outdir / "REPORT.md").write_text(report_md(graph, source_note), encoding="utf-8")
    embedded = json.dumps(graph).replace("<", "\\u003c")
    page = HTML_TEMPLATE.replace("__PROJECT__", html.escape(graph["meta"]["project"])) \
                        .replace("__GRAPH__", embedded)
    (outdir / "index.html").write_text(page, encoding="utf-8")
    # sharded index: manifest + per-language/module shards + contract index
    shards_dir = outdir / "shards"; shards_dir.mkdir(exist_ok=True)
    groups = collections.defaultdict(list)
    for n in graph["nodes"]:
        key = n["language"] or module_of(n["file"]) if n["file"] else n["kind"]
        groups[re.sub(r"[^A-Za-z0-9_.-]+", "_", str(key))].append(n)
    shard_meta = []
    for key in sorted(groups):
        fn = key + ".json"
        (shards_dir / fn).write_text(json.dumps(
            {"schema_version": SCHEMA_VERSION, "shard": key, "nodes": groups[key]}, indent=1),
            encoding="utf-8")
        shard_meta.append({"shard": key, "file": "shards/" + fn, "nodes": len(groups[key])})
    (outdir / "contract-index.json").write_text(
        json.dumps(contract_index(graph), indent=1), encoding="utf-8")
    (shards_dir / "manifest.json").write_text(json.dumps(
        {"schema_version": SCHEMA_VERSION, "extractor_version": EXTRACTOR_VERSION,
         "redaction_profile": graph["meta"].get("redaction_profile"),
         "counts": graph["meta"]["counts"], "shards": shard_meta,
         "contract_index": "contract-index.json"}, indent=1), encoding="utf-8")

def main(argv=None):
    ap = argparse.ArgumentParser(description="Unwire v2 codebase graph extractor")
    ap.add_argument("project"); ap.add_argument("--out", required=True)
    ap.add_argument("--source-note", default="")
    ap.add_argument("--redaction", choices=["full","redacted","summary-only"], default="redacted",
                    help="private default: redacted (applied before serialization)")
    ap.add_argument("--functions", action="store_true", help="opt-in bounded function call graph")
    ap.add_argument("--max-depth", type=int, default=6)
    ap.add_argument("--max-fanout", type=int, default=40)
    ap.add_argument("--runtime", default="", help="runtime overlay JSONL/log with explicit contract ids")
    ap.add_argument("--cache-dir", default="", help="incremental cache dir (default <out>/.unwire-cache)")
    ap.add_argument("--no-cache", action="store_true")
    ap.add_argument("--tree-sitter", choices=["auto","off"], default="auto")
    a = ap.parse_args(argv)
    cache_dir = None if a.no_cache else (a.cache_dir or str(Path(a.out) / ".unwire-cache"))
    graph = build(a.project, {"functions": a.functions, "max_depth": a.max_depth,
        "max_fanout": a.max_fanout, "runtime": a.runtime or None,
        "cache_dir": cache_dir, "tree_sitter": a.tree_sitter})
    graph = apply_redaction(graph, a.redaction)
    write_outputs(graph, a.out, a.source_note)
    m = graph["meta"]
    print(f"unwire: {m['project']} stack={m['stack']} nodes={m['counts']['nodes']} "
          f"edges={m['counts']['edges']} -> {a.out}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
