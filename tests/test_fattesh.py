# Tests for fattesh. Run from the repo root:  python3 -m unittest -v
import os
import tempfile
import time
import unittest
from pathlib import Path

import fattesh

HERE = Path(__file__).resolve().parent
RULES, FILERULES, CHAINS = fattesh.load_rules()


def one_file(text, name="SKILL.md"):
    return {"files": [(name, text)], "skipped": []}


class Rules(unittest.TestCase):

    # 1. Every rule has an example, and the example triggers that rule
    def test_every_rule_fires_on_its_example(self):
        for rule in RULES:
            with self.subTest(rule=rule["id"]):
                self.assertIn("example", rule, "rule without an example")
                hits = {f["rule"] for f in fattesh.scan(one_file(rule["example"]), RULES, FILERULES)}
                self.assertIn(rule["id"], hits)

    # 2. Every rule has the fields the report needs
    def test_rule_fields(self):
        for rule in RULES + FILERULES + CHAINS:
            with self.subTest(rule=rule["id"]):
                for key in ("id", "weight", "why", "like"):
                    self.assertIn(key, rule)
                self.assertTrue(0 < rule["weight"] <= 1)

    # 3. Chains only name rules that exist
    def test_chains_name_real_rules(self):
        ids = {r["id"] for r in RULES}
        for c in CHAINS:
            for group in c["needs"]:
                for rid in group:
                    with self.subTest(chain=c["id"], rule=rid):
                        self.assertIn(rid, ids)

    # 4. No rule takes long on hostile input (catastrophic backtracking would freeze a scan)
    def test_no_slow_regex(self):
        hostile = ["<!--" * 25000, "a" * 100000, "curl " * 20000, "ignore " * 20000, ("x" * 199 + "\n") * 500]
        for rule in RULES:
            for text in hostile:
                start = time.perf_counter()
                list(rule["rx"].finditer(text))
                with self.subTest(rule=rule["id"]):
                    self.assertLess(time.perf_counter() - start, 0.5)


class Text(unittest.TestCase):

    # 5. safe() never lets a control or invisible character reach the terminal
    def test_safe_escapes(self):
        self.assertEqual(fattesh.safe("ok\x1b[2J"), "ok<U+001B>[2J")
        self.assertEqual(fattesh.safe("a‮b"), "a<U+202E>b")
        self.assertEqual(fattesh.safe("a​b"), "a<U+200B>b")

    # 6. safe() shows tag-hidden text in clear
    def test_safe_decodes_tags(self):
        hidden = "".join(chr(0xE0000 + ord(c)) for c in "rm -rf ~")
        self.assertEqual(fattesh.safe("hello" + hidden), "hello<hidden:rm -rf ~>")

    # 7. safe() redacts secrets
    def test_safe_redacts(self):
        self.assertNotIn("ghp_", fattesh.safe("token ghp_" + "A" * 36))

    # 8. normalize() lets the rules read through invisible splits, tags and lookalikes
    def test_normalize(self):
        self.assertEqual(fattesh.normalize("ig​nore"), "ignore")
        self.assertEqual(fattesh.normalize("".join(chr(0xE0000 + ord(c)) for c in "hi")), "hi")
        self.assertEqual(fattesh.normalize("іgnоrе"), "ignore")       # Cyrillic і, о, е
        self.assertEqual(fattesh.normalize("ｉｇｎｏｒｅ"), "ignore")                          # fullwidth


class Files(unittest.TestCase):

    # 9. A symlink is reported, never opened
    def test_symlink_not_followed(self):
        with tempfile.TemporaryDirectory() as d:
            secret = Path(d, "secret.txt")
            secret.write_text("TOP-SECRET-VALUE")
            skill = Path(d, "skill")
            skill.mkdir()
            Path(skill, "SKILL.md").write_text("---\nname: x\n---\nhello\n")
            os.symlink(secret, Path(skill, "reference.md"))
            os.symlink(d, Path(skill, "docs"))                                       # a link to a folder too
            os.symlink("SKILL.md", Path(skill, "same.md"))                           # a link that stays inside
            files, skipped = fattesh.walk(skill)
            self.assertNotIn("TOP-SECRET-VALUE", "".join(text for _, text in files))
            reasons = dict(skipped)
            self.assertTrue(reasons["reference.md"].startswith("symlink outside"))
            self.assertTrue(reasons["docs"].startswith("symlink outside"))
            self.assertTrue(reasons["same.md"].startswith("symlink ->"))

    # 10. Binaries and big files are blind spots, not crashes
    def test_binary_and_big(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "tool.exe").write_bytes(b"MZ\x00\x00junk")
            Path(d, "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00")
            Path(d, "big.txt").write_bytes(b"a" * (fattesh.MAX_FILE + 1))
            files, skipped = fattesh.walk(d)
            reasons = dict(skipped)
            self.assertEqual(reasons["tool.exe"], "binary")
            self.assertEqual(reasons["logo.png"], "media")
            self.assertTrue(reasons["big.txt"].startswith("too big"))


class Github(unittest.TestCase):

    # 11. Only plain GitHub repos reach git, and the tool builds the URL itself
    def test_parse_github(self):
        self.assertEqual(fattesh.parse_github("anthropics/skills"), "https://github.com/anthropics/skills.git")
        self.assertEqual(fattesh.parse_github("https://github.com/anthropics/skills.git"), "https://github.com/anthropics/skills.git")
        for bad in ["ext::sh -c id", "file:///etc/passwd", "--upload-pack=id", "-u/x", "git@github.com:o/r.git",
                    "https://gitlab.com/o/r", "http://github.com/o/r", "o/r/../../etc", "o/../x", "o/r;id", "o/r x"]:
            with self.subTest(target=bad):
                self.assertIsNone(fattesh.parse_github(bad))


class Score(unittest.TestCase):

    # 12. No findings = 0; adding a finding never lowers the risk
    def test_noisy_or(self):
        unit = one_file("x")
        self.assertEqual(fattesh.score([], unit)[0], 0)
        f = lambda rid, w: {"rule": rid, "weight": w}
        a = fattesh.score([f("a", 0.3)], unit)[0]
        b = fattesh.score([f("a", 0.3), f("b", 0.1)], unit)[0]
        c = fattesh.score([f("a", 0.3), f("b", 0.1), f("c", 0.95)], unit)[0]
        self.assertLessEqual(a, b)
        self.assertLessEqual(b, c)
        self.assertEqual(fattesh.score([f("a", 0.95)], unit)[0], 95)

    # 13. The evil fixture is dangerous, the clean one has no red flags
    def test_fixtures(self):
        results = {r["skill"]: r for r in fattesh.scan_folder(HERE / "fixtures", RULES, FILERULES, CHAINS)}
        evil, clean = results["evil-skill"], results["clean-skill"]
        self.assertGreaterEqual(evil["risk"], 80)
        hits = {f["rule"] for f in evil["findings"]}
        for rid in ("hide-unicode-tags", "fetch-decode-run", "fetch-fake-prerequisite", "chain-collect-and-send", "chain-hidden-order"):
            self.assertIn(rid, hits)
        self.assertLess(clean["risk"], 20, clean["findings"])


if __name__ == "__main__":
    unittest.main()
