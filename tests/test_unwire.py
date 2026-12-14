import json, subprocess, sys, tempfile, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "sample"

class UnwireFixtureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = Path(tempfile.mkdtemp())
        r = subprocess.run([sys.executable, str(ROOT/"scripts"/"unwire.py"),
                            str(FIXTURE), "--out", str(cls.out)],
                           capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        cls.g = json.loads((cls.out/"graph.json").read_text())
        cls.nodes = {n["id"]: n for n in cls.g["nodes"]}
        cls.edges = cls.g["edges"]
    def has_edge(self, frm, to, relation):
        return any(e["from"]==frm and e["to"]==to and e["relation"]==relation
                   and ":" in e["evidence"] for e in self.edges)
    def test_stack_and_starts(self):
        self.assertIn("Electron", self.g["meta"]["stack"])
        self.assertIn("Go", self.g["meta"]["stack"])
        starts = {n["id"] for n in self.g["nodes"] if n["start"]}
        self.assertIn("file:rust/src/main.rs", starts)
        self.assertIn("file:relay/worker.py", starts)
        self.assertIn("file:gosvc/main.go", starts)
        self.assertIn("service:web", starts)
    def test_electron_ipc_and_bridge(self):
        self.assertTrue(self.has_edge("file:src/main/main.ts","ipc:app:invoke","ipc_handles"))
        self.assertTrue(self.has_edge("file:src/preload/preload.ts","ipc:app:invoke","ipc_invokes"))
        self.assertIn("external:window.app", self.nodes)
    def test_rpc_join_and_unmatched(self):
        self.assertTrue(self.has_edge("file:src/preload/preload.ts","rpc:auth.login","rpc_calls"))
        self.assertTrue(self.has_edge("file:rust/src/main.rs","rpc:auth.login","rpc_handles"))
        self.assertIn("ghost.missing", self.g["meta"]["unmatched"]["rpc_callers_without_handler"])
    def test_db_env_spawn_http_docker(self):
        self.assertIn("db:users", self.nodes); self.assertTrue(self.nodes["db:users"]["end"])
        self.assertIn("env:DATA_DIR", self.nodes); self.assertIn("env:RELAY_KEY", self.nodes)
        self.assertIn("external:process:engine-bin", self.nodes)
        self.assertIn("http:/health", self.nodes)
        self.assertIn("port:8080", self.nodes)
    def test_outputs_exist_and_verify(self):
        self.assertTrue((self.out/"index.html").exists())
        self.assertTrue((self.out/"REPORT.md").exists())
        r = subprocess.run([sys.executable, str(ROOT/"scripts"/"verify.py"),
                            str(self.out/"graph.json")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout+r.stderr)
        self.assertIn("OK", r.stdout)
    def test_no_secret_values(self):
        blob = (self.out/"graph.json").read_text()
        self.assertNotIn("RELAY_KEY=", blob)

if __name__ == "__main__":
    unittest.main()

class UnwireIaCTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = Path(tempfile.mkdtemp())
        r = subprocess.run([sys.executable, str(ROOT/"scripts"/"unwire.py"),
                            str(ROOT/"tests"/"fixtures"/"iac"), "--out", str(cls.out)],
                           capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        cls.g = json.loads((cls.out/"graph.json").read_text())
        cls.nodes = {n["id"]: n for n in cls.g["nodes"]}; cls.edges = cls.g["edges"]
    def has(self, frm, to, rel):
        return any(e["from"]==frm and e["to"]==to and e["relation"]==rel for e in self.edges)
    def test_terraform(self):
        self.assertIn("Terraform/OpenTofu", self.g["meta"]["stack"])
        self.assertIn("tf_backend:s3", self.nodes)
        self.assertTrue(self.nodes["tf_resource:aws_instance.web"]["end"])
        self.assertTrue(self.has("tf_resource:aws_instance.web","tf_resource:aws_vpc.main","tf_depends_on"))
        self.assertTrue(self.has("tf_module:app","tf_variable:region","tf_refs_var"))
        self.assertTrue(self.has("tf_output:web_ip","tf_resource:aws_instance.web","tf_refs_resource"))
        self.assertIn("tf_data:aws_ami.ubuntu", self.nodes)
    def test_ansible(self):
        self.assertIn("Ansible", self.g["meta"]["stack"])
        self.assertTrue(self.has("file:ansible/playbook.yml","ansible_role:web","ansible_uses_role"))
        self.assertTrue(self.has("ansible_task:Deploy app config","ansible_handler:Restart app","ansible_notifies"))
        self.assertTrue(self.has("ansible_task:Install nginx","ansible_handler:Restart app","ansible_notifies"))
        self.assertIn("ansible_host:web1.example.com", self.nodes)
        self.assertIn("ansible_var:app_port", self.nodes)
        self.assertEqual(self.nodes["file:ansible/wrapper.yml"]["kind"], "ansible_playbook")
        self.assertTrue(self.has("file:ansible/wrapper.yml","file:ansible/playbook.yml","ansible_imports"))
        self.assertTrue(self.has("ansible_task:Show system info","external:ansible-module:paloaltonetworks.panos.panos_op","ansible_manages_via"))
        self.assertTrue(self.has("file:ansible/wrapper.yml","external:ansible-vars-file:vars/fw.yml","ansible_includes"))
    def test_k8s_and_secrets(self):
        self.assertIn("k8s_resource:Deployment/web", self.nodes)
        blob = (self.out/"graph.json").read_text() + (self.out/"REPORT.md").read_text()
        self.assertNotIn("SHOULD-NEVER-APPEAR", blob)

import shutil
class UnwireV2Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = Path(tempfile.mkdtemp())
        r = subprocess.run([sys.executable, str(ROOT/"scripts"/"unwire.py"),
                            str(ROOT/"tests"/"fixtures"/"v2"), "--out", str(cls.out),
                            "--functions", "--runtime",
                            str(ROOT/"tests"/"fixtures"/"v2"/"runtime.jsonl")],
                           capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        cls.g = json.loads((cls.out/"graph.json").read_text())
        cls.nodes = {n["id"]: n for n in cls.g["nodes"]}; cls.edges = cls.g["edges"]
    def has(self, frm, to, rel):
        return any(e["from"]==frm and e["to"]==to and e["relation"]==rel for e in self.edges)
    def test_schema_redaction_stable_ids(self):
        self.assertEqual(self.g["meta"]["schema_version"], "2.0")
        self.assertEqual(self.g["meta"]["redaction_profile"], "redacted")  # private default
        self.assertTrue(all(n.get("stable_id") for n in self.g["nodes"]))
        self.assertTrue(all(e.get("stable_id") and e.get("resolution_status")
                            and e.get("observation_status") for e in self.edges))
    def test_secret_leak_scan_all_outputs(self):
        for name in ("graph.json", "REPORT.md", "index.html", "contract-index.json"):
            blob = (self.out/name).read_text()
            self.assertNotIn("SUPERSECRETVALUE123", blob, name)
        self.assertIn("[REDACTED]", (self.out/"graph.json").read_text())
        self.assertIn("Content-Security-Policy", (self.out/"index.html").read_text())
    def test_unresolved_contract_and_registry_candidate(self):
        self.assertIn("unresolved:rpc:ghost.missing", self.nodes)
        self.assertEqual(self.nodes["unresolved:rpc:ghost.missing"]["kind"], "contract_unresolved")
        self.assertTrue(any(e["relation"]=="calls_unresolved_contract"
                            and e["resolution_status"]=="unresolved" for e in self.edges))
        self.assertTrue(any(e["relation"]=="contract_maybe_handled_by"
                            and e["resolution_status"]=="dynamic_registry"
                            and e["to"]=="rpc:auth.login" for e in self.edges))
        report = (self.out/"REPORT.md").read_text()
        self.assertIn("NON-AUTHORITATIVE", report)  # hypotheses report-only
    def test_db_precision_no_fanout(self):
        self.assertTrue(any(e["to"]=="db:app_users" and e["relation"]=="db_accesses"
                            and e["confidence"]=="certain" for e in self.edges))
        self.assertNotIn("db:legacy_system", self.nodes)  # broad candidate: appendix only
        self.assertTrue(any(c["table_candidate"]=="legacy_system"
                            for c in self.g["meta"]["db_broad_candidates"]))
        self.assertTrue(any(n["kind"]=="db_access_unresolved" for n in self.g["nodes"]))
        self.assertTrue(any(e["relation"]=="db_maps_model" and e["to"]=="db:app_users"
                            for e in self.edges))  # JPA @Table certain
    def test_java_spring(self):
        self.assertIn("spring_controller:UserController", self.nodes)
        self.assertIn("http:/api/users/list", self.nodes)
        self.assertTrue(any(e["relation"]=="spring_injects" for e in self.edges))
        self.assertTrue(any(e["relation"]=="event_consumes" and e["to"]=="event:user.created.v1"
                            for e in self.edges))
        self.assertIn("spring_entity:User", self.nodes)
    def test_angular(self):
        self.assertIn("angular_component:app-root", self.nodes)
        self.assertIn("angular_route:/users", self.nodes)
        self.assertTrue(self.has("file:angular/app.component.ts", "http:/api/users/list", "http_calls"))
    def test_pulumi_cdk(self):
        self.assertTrue(any(n["kind"]=="pulumi_resource" for n in self.g["nodes"]))
        self.assertIn("pulumi_output:bucketId", self.nodes)
        self.assertTrue(any(n["kind"]=="cdk_construct" for n in self.g["nodes"]))
        self.assertIn("cdk_output:BucketName", self.nodes)
    def test_function_graph_optin(self):
        self.assertTrue(any(n["kind"]=="function" and n["name"]=="caller" for n in self.g["nodes"]))
        self.assertTrue(any(e["relation"]=="calls_function" for e in self.edges))
        out2 = Path(tempfile.mkdtemp())
        subprocess.run([sys.executable, str(ROOT/"scripts"/"unwire.py"),
                        str(ROOT/"tests"/"fixtures"/"v2"), "--out", str(out2)],
                       capture_output=True, text=True, check=True)
        g2 = json.loads((out2/"graph.json").read_text())
        self.assertFalse(any(n["kind"]=="function" for n in g2["nodes"]))  # opt-in only
    def test_runtime_overlay(self):
        self.assertEqual(self.g["meta"]["runtime"]["matched"], 1)
        self.assertEqual(self.g["meta"]["runtime"]["unmatched_explicit"], 1)
        self.assertTrue(any(e["relation"]=="runtime_observes"
                            and e["observation_status"]=="observed" for e in self.edges))
        self.assertIn("unresolved:runtime:never.static", self.nodes)
    def test_shards_and_contract_index(self):
        man = json.loads((self.out/"shards"/"manifest.json").read_text())
        self.assertEqual(man["schema_version"], "2.0"); self.assertTrue(man["shards"])
        idx = json.loads((self.out/"contract-index.json").read_text())
        self.assertIn("rpc_method:ghost.missing", idx)
    def test_summary_only_redaction(self):
        out2 = Path(tempfile.mkdtemp())
        subprocess.run([sys.executable, str(ROOT/"scripts"/"unwire.py"),
                        str(ROOT/"tests"/"fixtures"/"v2"), "--out", str(out2),
                        "--redaction", "summary-only"], capture_output=True, text=True, check=True)
        blob = (out2/"graph.json").read_text()
        self.assertNotIn("ghost.missing", blob); self.assertNotIn("SUPERSECRET", blob)
    def test_node_graph_ui_zoom_and_force(self):
        html = (self.out/"index.html").read_text()
        for marker in ('id="zoomIn"', 'id="zoomOut"', 'id="zoomPct"', 'id="fitBtn"',
                       'id="resetBtn"', 'id="relayoutBtn"', 'id="minimap"', 'id="legend"',
                       'id="kindChips"', "function tickForce", "function zoomAt",
                       "zoom-to-cursor", 'addEventListener("wheel"',
                       'addEventListener("pointerdown"', "pinchStart",
                       'ev.key==="0"', 'ev.key==="Escape"', "contract_unresolved",
                       # flow readability: big arrows, columns, trace chain, animation
                       'markerUnits="userSpaceOnUse"', 'markerWidth="21"',
                       "edge-flow", "@keyframes flowdash", "prefers-reduced-motion",
                       "FLOW_COLUMNS", "columnBandsSvg", "col-head", "EXTERNAL / END",
                       'id="layoutFlowBtn"', 'id="layoutForceBtn"', 'let layoutMode="flow"',
                       'id="chainStrip"', "function activateTrace", "function renderChain",
                       "chip-arrow", "──▶", "trace-badge", "function buildTraceThrough",
                       "function presetFlows", "Trace A–Z", "edge-label",
                       'id="tglEdgeLabels"', "arrow = direction of call",
                       "CONNECTED slice",
                       # storyboard default + system map + explore modes
                       'data-view="storyboard"', 'data-view="system"',
                       'data-view="explore"', 'let uiMode="storyboard"',
                       "Storyboard", "System Map", "Explore Graph",
                       'id="storyboard"', "function buildJourney",
                       "function renderStoryboard", "function gotoStoryboardNode",
                       "Static dependency path", "Journey ", "journeyPrev",
                       "journeyNext", "journeySelect", "story-card",
                       "stage-badge", "alternate branch", "cycle-marker",
                       "#F4F6F9", "min-width:320px", "max-width:640px",
                       "font-size:16px", "body.story-mode #minimapWrap",
                       "function buildArchitecture", "function renderCards",
                       "function buildDrill", "function cardEdgeGeom",
                       "CARD_W=210,CARD_H=68", "card-title", "font-size:16px",
                       "archGroups", "drillGroupId", "crumbBack",
                       "architecture-aggregate", "aggEdgeLabel", "×",
                       "Content-Security-Policy"):
            self.assertIn(marker, html, marker)
        # standalone: no external resources
        for bad in ("http://", "https://", "<link", "src="):
            self.assertNotIn(bad, html.split("const GRAPH=")[0], bad)
    def test_storyboard_journey_semantics(self):
        html = (self.out/"index.html").read_text()
        # journey type selector: Execution | Dependency | Data | Unresolved
        for t in ("execution", "dependency", "data", "unresolved"):
            self.assertIn('data-journey-type', html)
            self.assertIn(t + ":{label:", html, t)
        self.assertIn("JOURNEY_TYPES", html)
        self.assertIn("pickDefaultJourneyType", html)
        self.assertIn('id="journeyTypeBar"', html)
        self.assertIn("body.story-mode #journeyTypeBar{display:inline-flex}", html)
        # execution relation set: calls/spawns + proven dispatch transitions,
        # and NO imports inside the execution definition
        exec_block = html.split("execution:{label:")[1].split("dependency:{label:")[0]
        for rel in ("rpc_calls", "ipc_invokes", "http_calls",
                    "http_calls_external", "spawns",
                    "rpc_declares", "rpc_handles_by", "ipc_handles_by"):
            self.assertIn('"' + rel + '"', exec_block, rel)
        # ipc_handles is handler->channel (reverse); execution follows
        # ipc_handles_by channel->handler, never the reverse edge
        self.assertNotIn('"ipc_handles"', exec_block)
        self.assertNotIn('"imports"', exec_block)
        self.assertIn("EXTERNAL call", html)
        self.assertIn(".class-tag.external", html)
        dep_block = html.split("dependency:{label:")[1].split("data:{label:")[0]
        self.assertIn('new Set(["imports"])', dep_block)
        self.assertIn("Static dependency path", dep_block)
        self.assertIn("not execution flow", dep_block)
        # no substitution: honest empty state, no mixed-trace fallback in builder
        self.assertIn("No '+esc(type)+' journey from", html)
        self.assertIn("Imports are not substituted", html)
        builder = html.split("function buildJourney")[1].split("function journeyStarts")[0]
        self.assertNotIn("buildTraceThrough", builder)
        self.assertNotIn('"imports"', builder)
        # proven dispatch transitions visibly tagged; candidates dashed
        self.assertIn("proven dispatch transition", html)
        self.assertIn("candidate handler · not proven", html)
        self.assertIn("CANDIDATE HANDLER · NOT PROVEN", html)
        self.assertIn(".story-card.is-candidate{border-style:dashed", html)
        self.assertIn("contract_maybe_handled_by", html)
        # outline visible on desktop (220-240px), toggle actually hides it
        self.assertIn("#storyGrid{display:grid;grid-template-columns:232px", html)
        self.assertIn("#storyOutline{display:block", html)
        self.assertIn("#storyGrid.outline-hidden #storyOutline{display:none}", html)
        self.assertNotIn("#storyOutline{display:none}}", html)  # old media-query bug
        self.assertIn('el("outlineToggle").onclick', html)
        # graph sidebar + Flow/Force/Re-layout hidden in Storyboard only;
        # search / modes / journey nav remain
        self.assertIn("body.story-mode #graphControls", html)
        self.assertIn("body.story-mode #layoutFlowBtn", html)
        self.assertIn("body.story-mode #layoutForceBtn", html)
        self.assertIn("body.story-mode #relayoutBtn", html)
        self.assertIn('id="graphControls"', html)
        self.assertIn('id="search"', html)
        self.assertLess(html.index('id="search"'), html.index('id="graphControls"'))
        # evidence file:line off cards/connectors -> inspector only;
        # connector shows relation + class tag only
        story = html.split("function renderStoryboard")[1].split("function gotoStoryboardNode")[0]
        self.assertNotIn("e.evidence", story)
        self.assertNotIn("n.file", story)
        self.assertNotIn("ev2", html)
        self.assertIn("class-tag", html)
        self.assertIn("function connectorHtml", html)
        # compact cards/connectors, max 7 cards default, collapsed middle steps
        # fit 1280x720: cards 64-68px, connector 18-20px, padding 8, title 16
        self.assertIn("min-height:66px", html)
        self.assertIn(".story-connector{max-width:640px;height:19px", html)
        self.assertIn("padding:8px 14px", html)
        self.assertIn(".story-title{font-size:16px", html)
        self.assertIn("path.length>7&&!stepsExpanded", html)
        self.assertIn("data-expand-steps", html)
        self.assertIn("steps — expand", html)
        # END only when n.end; otherwise honest leaf + termination reason
        self.assertIn("function journeyTermination", html)
        self.assertIn("DEPENDENCY LEAF", html)
        self.assertIn("DATA LEAF", html)
        self.assertIn("END — proven terminal", html)
        self.assertIn("card journey limit", html)
        self.assertIn("cycles back into the shown path", html)
        self.assertIn("Termination: ", html)
        stage = html.split("function stageLabel")[1].split("function branchSummary")[0]
        self.assertIn("if(n.end)return", stage)
        self.assertNotIn('type==="dependency"||type==="data"', stage)
        # counts distinguish starts-with-path vs proven terminal
        self.assertIn("paths · ", html)
        self.assertIn("proven terminal", html)
        self.assertIn("provenCount", html)
        # whole sidebar hidden in Storyboard; search moves to header there,
        # sidebar search remains for System Map / Explore
        self.assertIn("body.story-mode #side", html)
        self.assertIn('id="storySearch"', html)
        self.assertIn('id="storySearchResults"', html)
        self.assertIn("body.story-mode #storySearchWrap{display:inline-block}", html)
        self.assertIn('el("storySearch")', html)
        # continuous connector through collapsed steps
        self.assertIn("collapse-wrap", html)
        self.assertIn(".collapse-wrap::before", html)
        # inspector collapsed until select (detail only opens via selectNode)
        self.assertIn("#detail{position:absolute", html)
        self.assertIn("transform:translateX(105%)", html)
        self.assertIn("body.story-mode #detail{width:min(330px,94vw)}", html)
    def test_node_click_explain_panel(self):
        html = (self.out/"index.html").read_text()
        for marker in ("How this flow works", "function buildNodeExplain",
                       "function explainEdges", "function explainStepText",
                       "data-explain-select", "data-explain-more",
                       "THIS NODE:", "upstream connected",
                       "downstream connected", "dependency only, not execution",
                       "UNKNOWN / not proven", "explain_pack",
                       'e.relation!=="rpc_handles"', 'e.relation!=="ipc_handles"',
                       "buildNodeExplain(id)"):
            self.assertIn(marker, html, marker)
        # CSP unchanged: still standalone, no network/LLM in HTML
        self.assertIn("default-src 'none'", html)
        # Simulate explain generation in Node with stubs on a synthetic
        # auth.login graph: preload calls, ipc declares, handlers handles.
        import shutil
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        seg = "/* ---------- node-click explain" + \
            html.split("/* ---------- node-click explain")[1] \
                .split("function selectNode")[0]
        harness = """
const esc=s=>String(s??"").replace(/&/g,"&amp;").replace(/</g,"&lt;")
 .replace(/>/g,"&gt;").replace(/"/g,"&quot;");
const REL_W=e=>60;
const JOURNEY_TYPES={execution:{relations:new Set(["rpc_calls","ipc_invokes",
 "http_calls","http_calls_external","spawns","rpc_declares","rpc_handles_by",
 "ipc_handles_by"])},data:{relations:new Set(["db_accesses","db_connects",
 "db_creates","db_maps_model","db_repository_access","event_refs",
 "event_consumes"])}};
const N=(id,name,kind)=>({id,name,kind});
const nodes=new Map([
 ["rpc:auth.login",N("rpc:auth.login","auth.login","rpc_method")],
 ["file:preload",N("file:preload","src/preload/preload.ts","file")],
 ["file:ipc",N("file:ipc","src/shared/ipc.ts","file")],
 ["file:handlers",N("file:handlers","rust/src/handlers.rs","file")],
 ["file:ui",N("file:ui","src/renderer/App.tsx","file")]]);
const E=(from,to,relation,evidence)=>({from,to,relation,evidence,
 confidence:"certain",resolution_status:"resolved"});
const edges=[
 E("file:preload","rpc:auth.login","rpc_calls","src/preload/preload.ts:283"),
 E("file:ipc","rpc:auth.login","rpc_declares","src/shared/ipc.ts:642"),
 E("rpc:auth.login","file:handlers","rpc_handles_by","rust/src/handlers.rs:871"),
 E("file:handlers","rpc:auth.login","rpc_handles","rust/src/handlers.rs:871"),
 E("file:ui","file:preload","imports","src/renderer/App.tsx:3")];
const inc=new Map(),out=new Map();
edges.forEach(e=>{if(!out.has(e.from))out.set(e.from,[]);
 out.get(e.from).push(e);if(!inc.has(e.to))inc.set(e.to,[]);
 inc.get(e.to).push(e);});
""" + seg + """
const htmlOut=buildNodeExplain("rpc:auth.login");
console.log(htmlOut);
if(!htmlOut.includes("preload.ts"))process.exit(2);
if(!htmlOut.includes("calls this via"))process.exit(3);
if(!htmlOut.includes("declared in"))process.exit(4);
if(!htmlOut.includes("ipc.ts:642"))process.exit(5);
if(!htmlOut.includes("handled by"))process.exit(6);
if(!htmlOut.includes("handlers.rs:871"))process.exit(7);
if(htmlOut.includes("rpc_handles<"))process.exit(8);
const dep=buildNodeExplain("file:preload");
if(!dep.includes("dependency only, not execution"))process.exit(9);
"""
        r = subprocess.run([node, "-e", harness], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("How this flow works", r.stdout)
    def test_mcp_smoke(self):
        reqs = "\n".join(json.dumps(r) for r in [
            {"jsonrpc":"2.0","id":1,"method":"initialize"},
            {"jsonrpc":"2.0","id":2,"method":"tools/list"},
            {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search","arguments":{"query":"ghost"}}},
            {"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"unresolved","arguments":{}}},
        ]) + "\n"
        r = subprocess.run([sys.executable, str(ROOT/"scripts"/"mcp_server.py"), str(self.out)],
                           input=reqs, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = [json.loads(x) for x in r.stdout.strip().splitlines()]
        self.assertEqual(len(lines), 4)
        self.assertIn("ghost", lines[2]["result"]["content"][0]["text"])
    def test_incremental_invalidation_deleted_file(self):
        work = Path(tempfile.mkdtemp()); proj = work/"proj"; out = work/"out"
        shutil.copytree(ROOT/"tests"/"fixtures"/"v2", proj)
        cmd = [sys.executable, str(ROOT/"scripts"/"unwire.py"), str(proj), "--out", str(out)]
        subprocess.run(cmd, capture_output=True, text=True, check=True)
        g1 = json.loads((out/"graph.json").read_text())
        self.assertIn("file:angular/app.component.ts", {n["id"] for n in g1["nodes"]})
        (proj/"angular"/"app.component.ts").unlink()
        subprocess.run(cmd, capture_output=True, text=True, check=True)
        g2 = json.loads((out/"graph.json").read_text())
        ids = {n["id"] for n in g2["nodes"]}
        self.assertNotIn("file:angular/app.component.ts", ids)  # stale node invalidated
        self.assertNotIn("angular_component:app-root", ids)
        self.assertIn("angular/app.component.ts", g2["meta"]["cache"]["removed_files"])
        self.assertGreater(g2["meta"]["cache"]["hits"], 0)  # unchanged files from cache

class UnwireExplainTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = Path(tempfile.mkdtemp())
        subprocess.run([sys.executable, str(ROOT/"scripts"/"unwire.py"),
                        str(FIXTURE), "--out", str(cls.out)],
                       capture_output=True, text=True, check=True)
        sys.path.insert(0, str(ROOT/"scripts"))
        import explain; cls.ex = explain
        cls.g = explain.load_graph(cls.out)
    def test_pack_citations_bounds(self):
        pack = self.ex.build_pack(self.g, "how does auth.login flow",
                                  max_nodes=6, max_edges=8)
        self.assertLessEqual(pack["node_count"], 6)
        self.assertLessEqual(pack["edge_count"], 8)
        cites = [f["citation"] for f in pack["facts"]]
        self.assertEqual(cites, [f"E{i+1}" for i in range(len(cites))])
        edge_facts = [f for f in pack["facts"] if f["kind"] == "edge"]
        self.assertTrue(any(f["relation"] == "rpc_calls" for f in edge_facts))
        self.assertTrue(all("evidence" in f and "confidence=" in f["text"]
                            for f in edge_facts))
    def test_extractive_cites_and_prompt_rules(self):
        pack = self.ex.build_pack(self.g, "how does auth.login flow")
        ans = self.ex.extractive_explain(pack)
        self.assertIn("[E", ans); self.assertIn("auth.login", ans)
        prompt = self.ex.build_prompt(pack)
        for rule in ("Never invent", "UNKNOWN", "NOT proven",
                     "dependency (imports) from execution", "[E#]"):
            self.assertIn(rule, prompt)
    def test_localhost_guard(self):
        self.assertEqual(self.ex.guard_base_url("http://127.0.0.1:11434"),
                         "http://127.0.0.1:11434")
        with self.assertRaises(ValueError):
            self.ex.guard_base_url("https://api.example.com")
        self.assertTrue(self.ex.guard_base_url("https://api.example.com",
                                               allow_remote=True))
    def test_mock_ollama_and_openai_compat(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        seen = {}
        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                seen[self.path] = body
                if self.path == "/api/chat":
                    out = {"message": {"content": "ollama says [E1]"}}
                else:
                    out = {"choices": [{"message": {"content": "compat says [E1]"}}]}
                data = json.dumps(out).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data))); self.end_headers()
                self.wfile.write(data)
            def log_message(self, *a): pass
        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_port}"
        try:
            self.assertIn("[E1]", self.ex.call_ollama(base, "qwen3:4b", "prompt"))
            self.assertIn("[E1]", self.ex.call_openai_compat(base, "local", "prompt"))
            self.assertEqual(seen["/api/chat"]["model"], "qwen3:4b")
        finally:
            srv.shutdown()
    def test_mcp_explain_pack(self):
        reqs = "\n".join(json.dumps(r) for r in [
            {"jsonrpc":"2.0","id":1,"method":"tools/list"},
            {"jsonrpc":"2.0","id":2,"method":"tools/call","params":
             {"name":"explain_pack","arguments":{"question":"how does auth.login flow"}}},
        ]) + "\n"
        r = subprocess.run([sys.executable, str(ROOT/"scripts"/"mcp_server.py"), str(self.out)],
                           input=reqs, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = [json.loads(x) for x in r.stdout.strip().splitlines()]
        self.assertIn("explain_pack", json.dumps(lines[0]))
        payload = json.loads(lines[1]["result"]["content"][0]["text"])
        self.assertIn("facts", payload["pack"]); self.assertIn("HARD RULES", payload["prompt"])
