import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import tomllib
import unittest
from contextlib import closing
from pathlib import Path

from open_security_agent.__main__ import database
from open_security_agent.catalog import ROOT, catalog, search
from open_security_agent.review import audit, compare


def fixture(stage):
    return json.loads((ROOT / "examples" / stage / "pod.json").read_bytes())


def run_audit(obj):
    return audit(json.dumps(obj).encode())


class ManifestTest(unittest.TestCase):
    def setUp(self):
        self.pod = fixture("before")

    def test_before_after_and_identity(self):
        rows = compare(run_audit(self.pod), run_audit(fixture("after")))
        self.assertEqual([r["id"].split("/")[-1] for r in rows if r["outcome"]=="corrected-declaration"],["K01","K02"])
        self.assertEqual(sum(r["outcome"]=="unchanged" for r in rows),3)

    def test_inheritance_and_override(self):
        key = "runAsNonRoot"
        rows = run_audit(self.pod)["observations"]
        self.assertTrue(rows[-1]["at"].endswith("/spec/securityContext/"+key))
        self.pod["spec"]["containers"][0]["securityContext"][key] = False
        row = run_audit(self.pod)["observations"][-1]
        self.assertIn("containers/0/",row["at"])
        self.assertEqual(row["state"],"review")

    def test_unknown_and_reorder(self):
        second = {"name":"logging"}
        self.pod["spec"]["containers"].append(second)
        left = run_audit(self.pod)
        self.assertEqual(sum(r["state"]=="unresolved" for r in left["observations"]),2)
        self.pod["spec"]["containers"].reverse()
        self.assertTrue(all(x["outcome"]=="unchanged" for x in compare(left,run_audit(self.pod))))

    def test_renamed_is_not_a_fix(self):
        left = run_audit(self.pod)
        self.pod["spec"]["containers"][0]["name"] = "other"
        changes = compare(left,run_audit(self.pod))
        self.assertEqual(sum(x["outcome"]=="not-comparable" for x in changes),6)

    def test_invalid_or_unsupported(self):
        for patch in ({"hostPID":"false"},{"containers":[]},{"os":{"name":"windows"}},{"securityContext":"x"}):
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                obj=copy.deepcopy(self.pod)
                obj["spec"].update(patch)
                run_audit(obj)
        self.pod["kind"]="Secret"
        with self.assertRaises(ValueError):
            run_audit(self.pod)

    def test_templates(self):
        for kind in ("Deployment","StatefulSet","DaemonSet","ReplicaSet","Job","CronJob"):
            pod=copy.deepcopy(self.pod)
            pod["kind"]=kind
            pod["apiVersion"]="batch/v1" if kind in ("Job","CronJob") else "apps/v1"
            pod["spec"]={"template":{"spec":pod["spec"]}}
            if kind=="CronJob":
                pod["spec"]={"jobTemplate":{"spec":pod["spec"]}}
            with self.subTest(kind=kind):
                self.assertEqual(len(run_audit(pod)["observations"]),5)

    def test_namespace_change_and_duplicates(self):
        left=run_audit(self.pod)
        self.pod["metadata"]["namespace"]="other"
        with self.assertRaises(ValueError):
            compare(left,run_audit(self.pod))
        self.pod["spec"]["initContainers"]=self.pod["spec"]["containers"]
        with self.assertRaises(ValueError):
            run_audit(self.pod)

    def test_bounded_output(self):
        self.pod["spec"]["containers"][0]["env"]=[{"name":"TEST","value":"should-never-appear"}]
        self.assertNotIn("should-never-appear",json.dumps(run_audit(self.pod)))


class KnowledgeTest(unittest.TestCase):
    def test_integrity(self):
        with closing(database()) as db:
            rows=catalog(db)
        docs={p.relative_to(ROOT).as_posix() for d in ("knowledge","architecture") for p in (ROOT/d).rglob("*.md")}
        self.assertEqual(docs,{r["path"] for r in rows})
        for row in rows:
            self.assertEqual(row["sha256"],hashlib.sha256((ROOT/row["path"]).read_bytes()).hexdigest())

    def test_routing_filter_and_miss(self):
        with closing(database()) as db:
            self.assertEqual(search(db,"Oracle listener",3)[0]["id"],"networking-oracle-listener")
            self.assertEqual(search(db,"zzqqxx",3),[])
            self.assertEqual(search(db,"Oracle listener",3,"mobile"),[])
            self.assertEqual(search(db,"the da",3),[])

    def test_legacy_domain_uses_canonical_metadata(self):
        with closing(database()) as db:
            rows = search(db, "Oracle listener", 3, "redes")
            self.assertEqual(rows, search(db, "Oracle listener", 3, "networking"))
            self.assertEqual(rows[0]["domain"], "networking")

    def test_english_security_topics_include_cwe_mappings(self):
        expected = {
            "SQL injection": "CWE-89",
            "XSS": "CWE-79",
            "SSRF": "CWE-918",
            "prompt injection": "CWE-1427",
            "path traversal": "CWE-22",
            "command injection": "CWE-78",
            "prototype pollution": "CWE-1321",
            "XXE": "CWE-611",
            "mass assignment": "CWE-915",
            "row level security": "CWE-284",
        }
        with closing(database()) as db:
            self.assertTrue(all(row["language"] == "en" for row in catalog(db)))
            for query, cwe in expected.items():
                with self.subTest(query=query):
                    self.assertIn(cwe, search(db, query, 1)[0]["cwe_ids"])

    def test_role_adapters(self):
        for f in (ROOT/"agents").glob("*.md"):
            name="open-security-agent-"+f.stem
            body=f.read_text().split("\n",1)[1].strip()
            toml=tomllib.loads((ROOT/".codex/agents"/(name+".toml")).read_text())
            self.assertEqual(body,toml["developer_instructions"].strip())
            self.assertIn(body,(ROOT/".claude/agents"/(name+".md")).read_text())
        for file in (".agents/skills/open-security-agent-review/SKILL.md",".dsh/skills/open-security-agent-review/SKILL.md",
                     ".claude/skills/open-security-agent-review/SKILL.md",".cursor/rules/open_security_agent.mdc","AGENTS.md","GEMINI.md"):
            self.assertTrue((ROOT/file).is_file(),file)

    def test_install_reapply_and_collision(self):
        script=ROOT/"integrations/install_skills.py"
        with tempfile.TemporaryDirectory() as temp:
            def run(client):
                return subprocess.run([sys.executable,script,client,"--projeto",temp],capture_output=True)
            for client in ("ambos","antigravity","deepseek","codex"):
                self.assertEqual(run(client).returncode,0)
            skill=Path(temp)/".agents/skills/cybersec-audit/SKILL.md"
            skill.write_text("local changes")
            self.assertNotEqual(run("codex").returncode,0)
            self.assertEqual(skill.read_text(),"local changes")
