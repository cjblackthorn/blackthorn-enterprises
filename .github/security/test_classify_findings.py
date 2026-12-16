import json
import pathlib
import subprocess
import tempfile
import unittest
from classify_findings import classified, digest, evaluate, FIELD_NOTES

class ExactExceptionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temp.name).resolve()
        self.file = "example.html"
        self.fragment = "verified fixture identifier"
        self.line = "data-cf-beacon " + self.fragment
        (self.root / self.file).write_text(self.line + "\n")
        self.policy = {"file_sha256": digest(self.file), "match_sha256": digest(self.fragment)}
        self.record = {"RuleID": "generic-api-key", "File": "/repo/" + self.file,
            "StartLine": 1, "EndLine": 1, "StartColumn": len("data-cf-beacon ") + 1,
            "EndColumn": len(self.line)}
    def tearDown(self):
        self.temp.cleanup()
    def match(self, record=None, repo=FIELD_NOTES, mode="dir"):
        return classified(record or self.record, self.root, mode, repo, self.policy)
    def test_exact_only(self):
        self.assertTrue(self.match())
        self.assertFalse(self.match(repo="another-site"))
        self.assertFalse(self.match(dict(self.record, RuleID="github-pat")))
        self.assertFalse(self.match(dict(self.record, File="/repo/other.html")))
        self.assertFalse(self.match(dict(self.record, StartColumn=self.record["StartColumn"]+1)))
        self.assertFalse(self.match(dict(self.record, EndLine=2)))
        self.assertFalse(self.match(dict(self.record, File="/repo/../example.html")))
        (self.root / self.file).write_text("data-cf-beacon changed credential\n")
        self.assertFalse(self.match())
    def test_history_exact_commit(self):
        def git(*args):
            return subprocess.check_output(["git", "-C", str(self.root), *args], stderr=subprocess.DEVNULL).decode().strip()
        git("init", "-q")
        git("add", self.file)
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture")
        commit = git("rev-parse", "HEAD")
        self.assertTrue(self.match(dict(self.record, File=self.file, Commit=commit), mode="git"))
        self.assertFalse(self.match(dict(self.record, File=self.file, Commit="bad"), mode="git"))
    def test_report_fail_closed(self):
        report = self.root / "report.json"
        self.assertEqual(evaluate(1, report, self.root, "dir", FIELD_NOTES, self.policy), (2,0,0))
        report.write_text(json.dumps([self.record, dict(self.record, RuleID="github-pat")]))
        self.assertEqual(evaluate(1, report, self.root, "dir", FIELD_NOTES, self.policy), (1,1,1))
        report.write_text(json.dumps([self.record]))
        self.assertEqual(evaluate(1, report, self.root, "dir", FIELD_NOTES, self.policy), (0,1,0))
        self.assertEqual(evaluate(0, report, self.root, "dir", FIELD_NOTES, self.policy), (2,0,0))
        report.write_text("invalid")
        self.assertEqual(evaluate(1, report, self.root, "dir", FIELD_NOTES, self.policy), (2,0,0))

if __name__ == "__main__":
    unittest.main()
