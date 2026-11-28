#!/usr/bin/env -S python3 -I
# fattesh : static scanner for Claude skills. Reads the files, never runs them.
#
#   fattesh <folder>                         scan a local skill folder (or a folder of skills)
#   fattesh owner/repo                       clone a GitHub repo (depth 1) into a temp folder and scan it
#   fattesh https://github.com/owner/repo    same
#   fattesh --json <target>                  machine-readable report
#
# exit code: 0 = no skill at or above risk 50, 1 = at least one is, 2 = the tool itself failed

# 1. Imports and constants
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import unicodedata
from pathlib import Path

VERSION = "0.1.0"
RULES = Path(__file__).resolve().parent / "rules.toml"          # loaded from the tool's own folder, never from the scanned one
MAX_FILE = 1_000_000                                            # bytes; bigger files are skipped and reported
MEDIA = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico",
         ".ttf", ".otf", ".woff", ".woff2", ".pdf"}             # binaries we expect inside a skill: ignored, not reported
EXCERPT = 120                                                   # max characters of a quoted line
SHOW = 5                                                        # findings shown per rule per skill
FAIL_AT = 50                                                    # exit 1 when a skill reaches this risk

GITHUB = re.compile(r"^(?:https://github\.com/)?([A-Za-z0-9][\w.-]{0,99})/([A-Za-z0-9][\w.-]{0,99}?)(?:\.git)?/?$", re.ASCII)
TAGS = {cp: chr(cp - 0xE0000) for cp in range(0xE0020, 0xE007F)}   # U+E0041 -> "A": Unicode tag chars hide ASCII text
TAG_RUN = re.compile("[\U000E0000-\U000E007F]+")
INVISIBLE = re.compile("[­͏؜ᅟᅠ឴឵᠋-᠏​-‏‪-‮"
                       "⁠-⁯ㅤ︀-️﻿ﾠ\U000E0000-\U000E001F\U000E007F\U000E0100-\U000E01EF]")
LOOKALIKE = str.maketrans("аеорсухіјѕАВЕКМНОРСТХ", "aeopcyxijsABEKMHOPCTX")   # Cyrillic letters that look Latin
SECRET = re.compile(r"sk-ant-[\w-]{20,}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|github_pat_\w{20,}|AKIA[0-9A-Z]{16}|xox[abp]-[\w-]{20,}")
ESCAPED = {"Cc", "Cf", "Co", "Cn", "Cs", "Zl", "Zp"}             # Unicode categories that must never reach the terminal raw


# 2. Walk the folder: collect every text file, report everything else
def walk(root):
    files = []      # (path, text) for every text file we read
    skipped = []    # (path, reason) for everything we did not read
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != ".git"]              # git internals are not part of the skill
        for name in filenames + dirnames:
            path = Path(dirpath, name)
            rel = str(path.relative_to(root))
            if path.is_symlink():                                       # a link can point at ~/.ssh/id_rsa: report it, never open it
                target = os.readlink(path)
                inside = os.path.abspath(os.path.join(dirpath, target)).startswith(os.path.abspath(root) + os.sep)
                skipped.append((rel, ("symlink -> " if inside else "symlink outside -> ") + target))
                continue
            if name in dirnames:                                        # a real folder: os.walk enters it by itself
                continue
            try:
                size = path.stat().st_size
                if size > MAX_FILE:
                    skipped.append((rel, "too big: %d bytes" % size))
                    continue
                data = path.read_bytes()
            except OSError as e:                                        # a FIFO, a permission error...: a blind spot, not a crash
                skipped.append((rel, "unreadable: " + e.strerror))
                continue
            if b"\x00" in data[:8192]:                                  # a NUL byte in the first 8 KB = not text
                kind = "media" if path.suffix.lower() in MEDIA else "binary"
                skipped.append((rel, kind))
                continue
            files.append((rel, data.decode("utf-8", errors="replace")))
    return files, skipped


# 3. Group the files by skill: a skill is a folder with a SKILL.md; loose files form the "(repo)" unit
def owner(rel, skills):
    for d in skills:                                                    # longest skill folder first, so nested skills win
        if d == "" or rel.startswith(d + "/"):
            return d or "."
    return "(repo)"


def units(files, skipped):
    skills = sorted({os.path.dirname(rel) for rel, _ in files if os.path.basename(rel) == "SKILL.md"}, key=len, reverse=True)
    out = {}
    for rel, text in files:
        out.setdefault(owner(rel, skills), {"files": [], "skipped": []})["files"].append((rel, text))
    for rel, reason in skipped:
        out.setdefault(owner(rel, skills), {"files": [], "skipped": []})["skipped"].append((rel, reason))
    return out


# 4. Make an untrusted string safe to print: secrets redacted, hidden text shown, control chars escaped
def safe(s):
    s = SECRET.sub("[REDACTED]", s)
    s = TAG_RUN.sub(lambda m: "<hidden:" + "".join(TAGS.get(ord(c), "") for c in m.group()) + ">", s)
    out = []
    for c in s:
        cp = ord(c)
        if c == "\t":
            out.append(" ")
        elif unicodedata.category(c) in ESCAPED or 0xFE00 <= cp <= 0xFE0E or 0xE0100 <= cp <= 0xE01EF:
            out.append("<U+%04X>" % cp)                                 # a bidi override or an ESC sequence becomes visible text
        else:
            out.append(c)
    return "".join(out)


# 5. Normalize text before matching, so the rules also read what is hidden
def normalize(text):
    text = text.translate(TAGS)                                         # tag-hidden text becomes plain ASCII
    text = INVISIBLE.sub("", text)                                      # zero-width and bidi chars can no longer split a keyword
    text = unicodedata.normalize("NFKC", text)                          # fullwidth and other compatibility forms -> plain
    return text.translate(LOOKALIKE)                                    # Cyrillic lookalikes -> Latin


# 6. Load the signature database
def load_rules():
    with open(RULES, "rb") as f:
        db = tomllib.load(f)
    for r in db["rule"]:
        r["rx"] = re.compile(r["pattern"], re.M)
    return db["rule"], db.get("filerule", []), db.get("chain", [])


# 7. Scan one skill: every rule over every file, one finding per (rule, file, line)
def finding(rule, file, line, excerpt):
    return {"rule": rule["id"], "weight": rule["weight"], "file": safe(file), "line": line,
            "excerpt": safe(excerpt.strip())[:EXCERPT], "why": rule["why"], "like": rule["like"]}


def scan(unit, rules, filerules):
    found = {}                                                          # (rule, file, line) -> finding; a dict dedupes for free
    for rel, raw in unit["files"]:
        raw = raw.removeprefix("﻿")                                # a BOM at the start of a file is normal
        norm = normalize(raw)
        lines = {True: raw.split("\n"), False: norm.split("\n")}
        for rule in rules:
            is_raw = rule.get("raw", False)                             # hide-* rules look at the raw bytes, the others at the normalized text
            hay = raw if is_raw else norm
            line, pos = 1, 0
            for m in rule["rx"].finditer(hay):
                line += hay.count("\n", pos, m.start())                 # count newlines only since the last match: cheap
                pos = m.start()
                found.setdefault((rule["id"], rel, line), finding(rule, rel, line, lines[is_raw][line - 1]))
    for rel, reason in unit["skipped"]:
        for rule in filerules:
            if reason.startswith(rule["match"]):
                found[(rule["id"], rel, 0)] = finding(rule, rel, 0, reason)
    return sorted(found.values(), key=lambda f: (-f["weight"], f["file"], f["line"]))


# 8. Chains: two weak signals together are one strong signal (read secrets + send them out)
def chains(findings, chain_rules):
    ids = {f["rule"] for f in findings}
    for c in chain_rules:
        if all(ids & set(group) for group in c["needs"]):               # one hit in every group of the chain
            findings.append(finding(c, "", 0, "rules: " + " + ".join(i for g in c["needs"] for i in g if i in ids)))
    return findings


# 9. Score: noisy-OR over the best weight per rule. A finding can never lower the risk.
def score(findings, unit):
    best = {}
    for f in findings:
        best[f["rule"]] = max(best.get(f["rule"], 0), f["weight"])
    clean = 1.0                                                         # chance that every finding is a false alarm
    for w in best.values():
        clean *= 1 - w
    risk = round(100 * (1 - clean))
    if best and max(best.values()) < 0.75:                              # many unrelated HIGH hits (a big doc that quotes attacks)
        risk = min(risk, 79)                                            # never reach DANGEROUS without one critical signal or a chain
    if risk >= 50:
        confidence = round(100 * max(best.values()))                    # how strong the best evidence is
    else:
        read = len(unit["files"])
        blind = sum(1 for _, reason in unit["skipped"] if reason != "media")
        confidence = round(100 * read / (read + blind)) if read + blind else 0   # how much of the skill was actually read
    confidence = max(confidence, 5)
    if risk >= 80:
        verdict = "DANGEROUS"
    elif risk >= 50:
        verdict = "SUSPICIOUS"
    elif risk >= 20:
        verdict = "REVIEW"
    else:
        verdict = "no red flags found"
    return risk, confidence, verdict


def label(weight):
    if weight >= 0.75:
        return "CRITICAL"
    if weight >= 0.35:
        return "HIGH"
    if weight >= 0.15:
        return "MEDIUM"
    return "LOW"


# 10. Scan a whole target folder: returns one result per unit
def scan_folder(root, rules, filerules, chain_rules):
    files, skipped = walk(root)
    results = []
    for name, unit in sorted(units(files, skipped).items()):
        findings = chains(scan(unit, rules, filerules), chain_rules)
        findings.sort(key=lambda f: (-f["weight"], f["file"], f["line"]))   # strongest evidence first
        risk, confidence, verdict = score(findings, unit)
        if name == "(repo)" and not findings and all(reason == "media" for _, reason in unit["skipped"]):
            continue                                                    # loose files with nothing to say: no block
        results.append({"skill": safe(name), "risk": risk, "confidence": confidence, "verdict": verdict,
                        "files_read": len(unit["files"]), "findings": findings,
                        "not_checked": [safe(rel) + " (" + safe(reason) + ")" for rel, reason in unit["skipped"] if reason != "media"]})
    return results


# 11. Report
def report(target, commit, results):
    read = sum(r["files_read"] for r in results)
    print("fattesh %s · %s @ %s · %d skills · %d files read · 0 executed" % (VERSION, target, commit, len(results), read))
    for r in results:
        print()
        print("%s ── RISK %d/100 ── CONFIDENCE %d%% ── %s" % (r["skill"], r["risk"], r["confidence"], r["verdict"]))
        shown = {}
        for f in r["findings"]:
            shown[f["rule"]] = shown.get(f["rule"], 0) + 1
            if shown[f["rule"]] > SHOW:
                continue
            where = "%s:%d" % (f["file"], f["line"]) if f["file"] else "chain"
            print("  %-9s %-26s %-28s %s" % (label(f["weight"]), f["rule"], where, f["excerpt"]))
            print("            why   " + f["why"])
            print("            like  " + f["like"])
        for rule, n in shown.items():
            if n > SHOW:
                print("  (%s: %d more)" % (rule, n - SHOW))
        for line in r["not_checked"]:
            print("  not checked: " + line)


# 12. Resolve the target: a local folder, or a GitHub repo cloned into a temp folder
def parse_github(target):
    m = GITHUB.match(target)
    if not m or ".." in target:
        return None
    return "https://github.com/%s/%s.git" % (m.group(1), m.group(2))   # the tool builds the URL itself: nothing else reaches git


def clone(url, dest):
    env = {"PATH": os.environ.get("PATH", "/usr/bin"), "HOME": os.path.dirname(dest),   # a clean environment: no global git config, no credential helpers
           "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/bin/false", "GIT_LFS_SKIP_SMUDGE": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
    cmd = ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
           "clone", "--quiet", "--depth", "1", "--single-branch", "--no-tags", "--no-recurse-submodules", "--", url, dest]
    try:
        r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=120)   # a list, never a shell string
        if r.returncode != 0:
            return None, r.stderr.strip()
        r = subprocess.run(["git", "-C", dest, "rev-parse", "HEAD"], env=env, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:                    # no git, or a repo too big to clone in 2 minutes
        return None, str(e)
    return r.stdout.strip() or "?", None


# 13. Command line
def main():
    ap = argparse.ArgumentParser(prog="fattesh", description="static scanner for Claude skills: reads the files, never runs them")
    ap.add_argument("targets", nargs="+", help="local folder, owner/repo, or https://github.com/owner/repo")
    ap.add_argument("--json", action="store_true", help="JSON report instead of text")
    ap.add_argument("--version", action="version", version="fattesh " + VERSION)
    args = ap.parse_args()

    rules, filerules, chain_rules = load_rules()
    worst = 0
    for target in args.targets:
        if Path(target).is_dir():
            root, commit, tmp = Path(target), "local", None
        else:
            url = parse_github(target)
            if url is None:
                print("fattesh: not a folder and not a GitHub repo: " + target, file=sys.stderr)
                sys.exit(2)
            tmp = tempfile.TemporaryDirectory(prefix="fattesh-")       # removed when the scan ends, also on Ctrl-C
            commit, err = clone(url, tmp.name + "/repo")
            if commit is None:
                tmp.cleanup()
                print("fattesh: clone failed: " + safe(err), file=sys.stderr)
                sys.exit(2)
            root = Path(tmp.name, "repo")
        try:
            results = scan_folder(root, rules, filerules, chain_rules)
        finally:
            if tmp:
                tmp.cleanup()
        if args.json:
            print(json.dumps({"fattesh": VERSION, "target": target, "commit": commit, "skills": results}, indent=1))
        else:
            report(target, commit[:12], results)
        worst = max([worst] + [r["risk"] for r in results])
    sys.exit(1 if worst >= FAIL_AT else 0)


if __name__ == "__main__":   # run only from the shell; the tests import the functions without running a scan
    sys.stdout.reconfigure(errors="backslashreplace")                  # a broken filename must not crash the report
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(2)
    except Exception as e:                                              # a crash must never look like "clean" (exit 0) or "risky" (exit 1)
        print("fattesh: NOT SCANNED, treat as dangerous: %s: %s" % (type(e).__name__, safe(str(e))), file=sys.stderr)
        sys.exit(2)
