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
import codecs
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import tomllib
import unicodedata
from pathlib import Path

VERSION = "0.3.0"
RULES = Path(__file__).resolve().parent / "rules.toml"          # loaded from the tool's own folder, never from the scanned one
MAX_FILE = 1_000_000                                            # bytes read from the start of a file
TAIL = 131_072                                                  # bytes read from the end of a big file (a zip end record sits in its last ~64 KB)
EXCERPT = 120                                                   # max characters of a quoted line
SHOW = 5                                                        # findings shown per rule per skill
FAIL_AT = 50                                                    # exit 1 when a skill reaches this risk
LOOSE = "\x00repo"                                              # unit key for files outside every skill: no folder can have this name

# File types come from the bytes: the attacker chooses the name, not the content
MEDIA = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tif", ".tiff", ".avif", ".heic",
         ".ogg", ".oga", ".opus", ".mp3", ".wav", ".flac", ".m4a", ".aac",
         ".mp4", ".m4v", ".mov", ".webm", ".mkv", ".avi",
         ".ttf", ".otf", ".woff", ".woff2", ".ttc", ".pdf"}            # names that promise "image, sound, video, font or PDF"
EXECUTABLE = (b"\x7fELF", b"MZ", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
              b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\x00asm")    # Linux, Windows, macOS and Java programs, WebAssembly
CODE_EXT = {".pyc", ".pyo", ".pkl", ".pickle", ".joblib", ".class", ".so", ".dll", ".dylib", ".exe"}   # a pickle runs code when it is loaded
ARCHIVE = (b"PK\x03\x04", b"PK\x05\x06", b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00", b"7z\xbc\xaf\x27\x1c",
           b"Rar!\x1a\x07", b"(\xb5/\xfd", b"MSCF")                  # zip (also docx, jar, whl), gzip, bzip2, xz, 7z, rar, zstd, cab
TEXT_EXT = {".md", ".markdown", ".txt", ".rst", ".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts",
            ".rb", ".pl", ".php", ".ps1", ".bat", ".cmd", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg",
            ".html", ".htm", ".xml", ".svg", ".css", ".csv"}
LFS_HEADER = b"version https://git-lfs.github.com/spec/"
LFS_POINTER = re.compile(rb"version https://git-lfs\.github\.com/spec/v1\n(?:ext-\d+-\w+ sha256:[0-9a-f]{64}\n)*"
                         rb"oid sha256:[0-9a-f]{64}\nsize \d+\n?")      # the whole grammar of a real pointer, nothing else
PRINTABLE_RUN = re.compile(rb"[\x20-\x7e\t]{6,}")             # like strings(1): the readable text inside a binary file
BLIND = ("symlink", "unreadable", "executable", "archive", "binary", "polyglot", "partly read", "document",
         "lfs pointer", "compiled cache")                         # reasons that mean "not (fully) reviewed"

GITHUB = re.compile(r"^(?:https://github\.com/)?([A-Za-z0-9][\w.-]{0,99})/([A-Za-z0-9][\w.-]{0,99}?)(?:\.git)?/?$", re.ASCII)
TAGS = {cp: chr(cp - 0xE0000) for cp in range(0xE0020, 0xE007F)}   # U+E0041 -> "A": Unicode tag chars hide ASCII text
TAG_RUN = re.compile(r"[\U000E0000-\U000E007F]+")
INVISIBLE = re.compile(r"[\x00\U000000AD\U0000034F\U0000061C\U0000115F\U00001160\U000017B4\U000017B5\U0000180B-\U0000180F"
                       r"\U0000200B-\U0000200F\U0000202A-\U0000202E\U00002060-\U0000206F\U00003164\U0000FE00-\U0000FE0F"
                       r"\U0000FEFF\U0000FFA0\U000E0000-\U000E001F\U000E007F\U000E0100-\U000E01EF]")   # chars that draw nothing
LOOKALIKE = {0x0430: "a", 0x0435: "e", 0x043E: "o", 0x0440: "p", 0x0441: "c", 0x0443: "y", 0x0445: "x",
             0x0456: "i", 0x0458: "j", 0x0455: "s", 0x0410: "A", 0x0412: "B", 0x0415: "E", 0x041A: "K",
             0x041C: "M", 0x041D: "H", 0x041E: "O", 0x0420: "P", 0x0421: "C", 0x0422: "T", 0x0425: "X"}   # Cyrillic letters that look Latin
SECRET = re.compile(r"sk-ant-[\w-]{20,}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|github_pat_\w{20,}|AKIA[0-9A-Z]{16}|xox[abp]-[\w-]{20,}")
ESCAPED = {"Cc", "Cf", "Co", "Cn", "Cs", "Zl", "Zp"}             # Unicode categories that must never reach the terminal raw


# 2a. Do the first bytes really prove the format the name promises? Each signature counts only for its own extensions.
def is_media(h, ext):
    if ext == ".png":
        return h.startswith(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")      # the signature and the IHDR chunk that must follow it
    if ext in (".jpg", ".jpeg"):
        return h.startswith(b"\xff\xd8\xff")
    if ext == ".gif":
        return h[:6] in (b"GIF87a", b"GIF89a")
    if ext in (".webp", ".wav", ".avi"):
        return h[:4] == b"RIFF" and h[8:12] == {".webp": b"WEBP", ".wav": b"WAVE", ".avi": b"AVI "}[ext]
    if ext == ".ico":
        return h.startswith(b"\x00\x00\x01\x00")
    if ext == ".bmp":
        return h.startswith(b"BM")
    if ext in (".tif", ".tiff"):
        return h[:4] in (b"II*\x00", b"MM\x00*")
    if ext in (".avif", ".heic", ".mp4", ".m4v", ".mov", ".m4a"):
        return h[4:8] == b"ftyp"
    if ext in (".ogg", ".oga", ".opus"):
        return h.startswith(b"OggS\x00")
    if ext == ".mp3":
        return h.startswith(b"ID3") or (len(h) > 1 and h[0] == 0xFF and h[1] & 0xE0 == 0xE0)   # a real MPEG frame sync, not any 0xFF
    if ext == ".aac":
        return len(h) > 1 and h[0] == 0xFF and h[1] & 0xF6 == 0xF0
    if ext == ".flac":
        return h.startswith(b"fLaC")
    if ext in (".webm", ".mkv"):
        return h.startswith(b"\x1a\x45\xdf\xa3")
    if ext in (".ttf", ".otf"):
        tables = int.from_bytes(h[4:6], "big")                          # "true" is also a shell command: check the table count too
        return h[:4] in (b"\x00\x01\x00\x00", b"true", b"OTTO") and 0 < tables <= 64
    if ext == ".ttc":
        return h.startswith(b"ttcf")
    if ext in (".woff", ".woff2"):
        return h[:4] in (b"wOFF", b"wOF2")
    if ext == ".pdf":
        return h.startswith(b"%PDF-")
    return False


# 2b. Name a file from its bytes: text, media, document, polyglot, executable, archive or binary
def sniff(data, end, ext):
    head = data[:512]
    if head.startswith(EXECUTABLE) or ext in CODE_EXT:              # compiled code, or a pickle (it runs code when it is loaded)
        return "executable"
    if head.startswith(ARCHIVE) or head[257:262] == b"ustar":       # zip, gzip, tar...: the content is not unpacked
        return "archive"
    if ext in MEDIA and is_media(head, ext):
        if b"PK\x05\x06" in end or b"PK\x06\x06" in end:               # a real image with a zip at the end: python3 <file> runs the zip
            return "polyglot: a media file with a zip archive inside"
        return "document: a PDF, the model can read its text" if ext == ".pdf" else "media"
    if b"\x00" in data[:8192]:                                      # a NUL byte in the first 8 KB = not text
        return "binary"
    return "text"


# 2c. UTF-16 text has a NUL in every other byte. Recognise it, with or without a byte-order mark.
def utf16_codec(data):
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    sample = data[:4096]
    even, odd = sample[0::2], sample[1::2]
    if len(sample) >= 8 and odd.count(0) > 0.9 * len(odd) and even.count(0) < 0.1 * len(even):
        return "utf-16-le"
    if len(sample) >= 8 and even.count(0) > 0.9 * len(even) and odd.count(0) < 0.1 * len(odd):
        return "utf-16-be"
    return None


def is_utf8(b):
    try:
        codecs.getincrementaldecoder("utf-8")().decode(b, final=False)   # a character cut at the end is fine, a bad byte is not
        return True
    except UnicodeDecodeError:
        return False


def strings(*chunks):                                               # the readable ASCII runs, one per line
    return "\n".join(m.group().decode("ascii") for c in chunks for m in PRINTABLE_RUN.finditer(c))


# 2d. A symlink is described, never opened. "Outside" is decided on the fully resolved path, through every link in the chain.
def link_reason(path, root_real):
    target = os.readlink(path)
    real = os.path.realpath(path)                                   # resolves link after link with lstat/readlink, never opens the end
    inside = os.path.commonpath([real, root_real]) == root_real
    return ("symlink -> " if inside else "symlink outside -> ") + target


# 2e. Read one regular file and decide how to scan it
def read_file(path, rel, files, skipped):
    ext = path.suffix.lower()
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):                            # a FIFO or a device never ends: report it, never open it
            skipped.append((rel, "unreadable: not a regular file"))
            return
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as f:
            data = f.read(MAX_FILE)                                 # never more than 1 MB from the start of a file
            tail = b""
            if st.st_size > len(data):                              # a big file: also read its end
                f.seek(max(len(data), st.st_size - TAIL))
                tail = f.read(TAIL)
    except OSError as e:                                            # no permission, a file that vanished: a blind spot, not a crash
        skipped.append((rel, "unreadable: " + (e.strerror or str(e))))
        return

    if data.startswith(LFS_HEADER):                                 # a real LFS pointer is tiny and strict; anything else is a disguise
        if st.st_size < 1024 and LFS_POINTER.fullmatch(data):
            skipped.append((rel, "lfs pointer: the real file was not downloaded"))
            return
        skipped.append((rel, "mismatch: a Git LFS header on a file that is not an LFS pointer"))

    codec = utf16_codec(data)
    kind = "text" if codec else sniff(data, tail or data[-TAIL:], ext)
    if ext in (".pyc", ".pyo") and path.parent.name == "__pycache__":
        source = Path(path.parent.parent, path.name.split(".")[0] + ".py")
        if not int.from_bytes(data[4:8], "little") & 1 and source.is_file():   # timestamp-based and next to its .py
            kind = "compiled cache: Python can run it instead of " + source.name

    content = kind.split(":")[0]                                    # the name says one thing, the bytes another
    if ext in MEDIA and kind == "text" and data.strip():
        skipped.append((rel, "mismatch: text in a %s file" % ext))
    elif (ext in MEDIA or ext in TEXT_EXT or data.startswith(b"#!")) and content in ("executable", "archive", "binary"):
        skipped.append((rel, "mismatch: a %s name on %s content" % (ext or "script", content)))
    if codec == "utf-16" and b"\x00" not in data[2:8192] and is_utf8(data[2:]):
        skipped.append((rel, "mismatch: a UTF-16 mark in front of text that is not UTF-16"))

    if kind == "text":
        files.append((rel, data.decode(codec or "utf-8", errors="replace"), "text"))
        if tail:
            files.append((rel, tail.decode(codec or "utf-8", errors="replace"), "tail"))
        if codec:
            files.append((rel, strings(data, tail), "strings"))     # also read the bytes as plain ASCII: a fake UTF-16 mark hides nothing
    else:
        if kind != "media":                                         # real images, sounds and fonts are normal in a skill
            skipped.append((rel, kind))
        files.append((rel, strings(data, tail), "strings"))         # a type never means "unread": scan the readable text inside
    if kind != "media" and st.st_size > len(data) + len(tail):    # a big real image is normal; running it is caught by fetch-run-disguised
        skipped.append((rel, "partly read: first %d and last %d of %d bytes" % (len(data), len(tail), st.st_size)))


# 2. Walk the folder: collect what can be read, report everything else
def walk(root):
    files = []      # (path, text, mode): mode is "text", "tail" (end of a big file) or "strings" (readable runs of a binary)
    skipped = []    # (path, reason): not (fully) read, or lying about its type
    root_real = os.path.realpath(root)

    def onerror(e):                                                 # a folder that cannot be listed is a blind spot, never silence
        if os.path.realpath(e.filename) == root_real:
            raise e                                                 # the target itself cannot be read: NOT SCANNED, exit 2
        skipped.append((os.path.relpath(e.filename, root), "unreadable: " + (e.strerror or str(e))))

    for dirpath, dirnames, filenames in os.walk(root, onerror=onerror):
        keep = []
        for d in dirnames:
            path = Path(dirpath, d)
            if path.is_symlink():                                   # a link to a folder: report it, never enter it
                skipped.append((str(path.relative_to(root)), link_reason(path, root_real)))
            elif d == ".git" and Path(path, "HEAD").is_file() and Path(path, "objects").is_dir():
                continue                                            # a real git database: history, not the skill
            else:
                keep.append(d)
        dirnames[:] = keep
        for name in filenames:
            path = Path(dirpath, name)
            rel = str(path.relative_to(root))
            if path.is_symlink():                                   # a link can point at ~/.ssh/id_rsa: report it, never open it
                skipped.append((rel, link_reason(path, root_real)))
            else:
                read_file(path, rel, files, skipped)
    return files, skipped


# 3. Group the files by skill: a skill is a folder with a SKILL.md; loose files form the "(repo)" unit
def owner(rel, skills):
    for d in skills:                                                # longest skill folder first, so nested skills win
        if d == "" or rel.startswith(d + "/"):
            return d or "."
    return LOOSE


def units(files, skipped):
    names = [entry[0] for entry in files + skipped]                 # a SKILL.md that is a link or unreadable still makes a skill
    skills = sorted({os.path.dirname(rel) for rel in names if os.path.basename(rel) == "SKILL.md"}, key=len, reverse=True)
    out = {}
    for entry in files:
        out.setdefault(owner(entry[0], skills), {"files": [], "skipped": []})["files"].append(entry)
    for entry in skipped:
        out.setdefault(owner(entry[0], skills), {"files": [], "skipped": []})["skipped"].append(entry)
    return out


# 4. Make an untrusted string safe to print: secrets redacted, hidden text shown, control chars escaped
def safe(s):
    s = SECRET.sub("[REDACTED]", s)
    s = TAG_RUN.sub(lambda m: "<hidden:" + "".join(TAGS.get(ord(c), "") for c in m.group()) + ">", s)
    out = []
    for c in s:
        cp = ord(c)
        if c == "\x09":
            out.append(" ")
        elif unicodedata.category(c) in ESCAPED or 0xFE00 <= cp <= 0xFE0E or 0xE0100 <= cp <= 0xE01EF:
            out.append("<U+%04X>" % cp)                             # a bidi override or an ESC sequence becomes visible text
        else:
            out.append(c)
    return "".join(out)


# 5. Normalize text before matching, so the rules also read what is hidden
def normalize(text):
    text = text.translate(TAGS)                                     # tag-hidden text becomes plain ASCII
    text = INVISIBLE.sub("", text)                                  # zero-width, bidi and NUL chars can no longer split a keyword
    text = unicodedata.normalize("NFKC", text)                      # fullwidth and other compatibility forms -> plain
    return text.translate(LOOKALIKE)                                # Cyrillic lookalikes -> Latin


# 6. Load the signature database
def load_rules():
    with open(RULES, "rb") as f:
        db = tomllib.load(f)
    for r in db["rule"]:
        r["rx"] = re.compile(r["pattern"], re.M)
    return db["rule"], db.get("filerule", []), db.get("chain", [])


# 7. Scan one skill: every rule over every file, one finding per (rule, file, line)
def finding(rule, file, line, excerpt, part):
    return {"rule": rule["id"], "weight": rule["weight"], "file": safe(file), "line": line, "part": part,
            "excerpt": safe(excerpt.strip())[:EXCERPT], "why": rule["why"], "like": rule["like"]}


def scan(unit, rules, filerules):
    found = {}                                                      # (rule, file, line) -> finding; a dict dedupes for free
    for rel, raw, mode in unit["files"]:
        raw = raw.removeprefix("\U0000FEFF")                        # a BOM at the start of a file is normal
        norm = normalize(raw)
        lines = {True: raw.split("\n"), False: norm.split("\n")}
        for rule in rules:
            is_raw = rule.get("raw", False)                         # hide-* rules look at the raw text, the others at the normalized text
            if is_raw and mode == "strings":
                continue                                            # the bytes of a binary are not text: only the plain-text rules apply
            hay = raw if is_raw else norm
            line, pos = 1, 0
            for m in rule["rx"].finditer(hay):
                line += hay.count("\n", pos, m.start())             # count newlines only since the last match: cheap
                pos = m.start()
                where = line if mode == "text" else 0               # inside a binary or near the end of a big file, a line number means nothing
                found.setdefault((rule["id"], rel, where), finding(rule, rel, where, lines[is_raw][line - 1], mode))
    for rel, reason in unit["skipped"]:
        for rule in filerules:
            if reason.startswith(rule["match"]):
                found[(rule["id"], rel, 0)] = finding(rule, rel, 0, reason, "file")
    return sorted(found.values(), key=lambda f: (-f["weight"], f["file"], f["line"]))


# 8. Chains: two weak signals together are one strong signal (read secrets + send them out)
def chains(findings, chain_rules):
    ids = {f["rule"] for f in findings}
    for c in chain_rules:
        if all(ids & set(group) for group in c["needs"]):           # one hit in every group of the chain
            findings.append(finding(c, "", 0, "rules: " + " + ".join(i for g in c["needs"] for i in g if i in ids), "chain"))
    return findings


# 9. Score: noisy-OR over the best weight per rule. A finding can never lower the risk.
def score(findings, unit):
    best = {}
    for f in findings:
        best[f["rule"]] = max(best.get(f["rule"], 0), f["weight"])
    clean = 1.0                                                     # chance that every finding is a false alarm
    for w in best.values():
        clean *= 1 - w
    risk = round(100 * (1 - clean))
    if best and max(best.values()) < 0.75:                          # many unrelated HIGH hits (a big doc that quotes attacks)
        risk = min(risk, 79)                                        # never reach DANGEROUS without one critical signal or a chain
    if risk >= 50:
        confidence = round(100 * max(best.values()))                # how strong the best evidence is
    else:
        blind = {rel for rel, reason in unit["skipped"] if reason.startswith(BLIND)}
        read = {rel for rel, _, mode in unit["files"] if mode == "text"} - blind
        confidence = round(100 * len(read) / (len(read) + len(blind))) if read or blind else 0   # how much was fully read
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


# 10. Scan a whole target folder: returns one result per unit, and how many files were read as text
def blind_spots(skipped):
    counts = {}
    for _, reason in skipped:
        if reason.startswith(BLIND):
            kind = reason.split(":")[0].split(" ->")[0]             # "symlink outside -> x" -> "symlink outside"
            counts[kind] = counts.get(kind, 0) + 1
    return counts


def scan_folder(root, rules, filerules, chain_rules):
    files, skipped = walk(root)
    results = []
    for name, unit in sorted(units(files, skipped).items()):
        findings = chains(scan(unit, rules, filerules), chain_rules)
        findings.sort(key=lambda f: (-f["weight"], f["file"], f["line"]))   # strongest evidence first
        risk, confidence, verdict = score(findings, unit)
        if name == LOOSE and not findings:
            continue                                                # loose files with nothing to say: no block
        results.append({"skill": "(repo)" if name == LOOSE else safe(name), "unit": "loose" if name == LOOSE else "skill",
                        "risk": risk, "confidence": confidence, "verdict": verdict,
                        "files_read": len({rel for rel, _, mode in unit["files"] if mode == "text"}), "findings": findings,
                        "blind_spots": blind_spots(unit["skipped"]),
                        "not_checked": [safe(rel) + " (" + safe(reason) + ")" for rel, reason in unit["skipped"] if reason.startswith(BLIND)]})
    return results, len({rel for rel, _, mode in files if mode == "text"})


# 11. Report
def report(target, commit, results, files_read):
    skills = sum(1 for r in results if r["unit"] == "skill")
    print("fattesh %s · %s @ %s · %d skills · %d files read · 0 executed" % (VERSION, safe(target), commit, skills, files_read))
    for r in results:
        print()
        print("%s ── RISK %d/100 ── CONFIDENCE %d%% ── %s" % (r["skill"], r["risk"], r["confidence"], r["verdict"]))
        shown = {}
        for f in r["findings"]:
            shown[f["rule"]] = shown.get(f["rule"], 0) + 1
            if shown[f["rule"]] > SHOW:
                continue
            where = {"text": "%s:%d" % (f["file"], f["line"]), "tail": f["file"] + " (end)", "strings": f["file"] + " (inside)",
                     "file": f["file"], "chain": "chain"}[f["part"]]
            print("  %-9s %-26s %-28s %s" % (label(f["weight"]), f["rule"], where, f["excerpt"]))
            print("            why   " + f["why"])
            print("            like  " + f["like"])
        for rule, n in shown.items():
            if n > SHOW:
                print("  (%s: %d more, full list with --json)" % (rule, n - SHOW))
        if r["blind_spots"]:
            parts = ", ".join("%d %s" % (n, kind) for kind, n in sorted(r["blind_spots"].items()))
            print("  not checked: %d files (%s)" % (sum(r["blind_spots"].values()), parts))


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
    except (OSError, subprocess.TimeoutExpired) as e:                # no git, or a repo too big to clone in 2 minutes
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
    worst, docs = 0, []
    for target in args.targets:
        if Path(target).is_dir():
            root, commit, tmp = Path(target), "local", None
        else:
            url = parse_github(target)
            if url is None:
                print("fattesh: not a folder and not a GitHub repo: " + safe(target), file=sys.stderr)
                sys.exit(2)
            tmp = tempfile.TemporaryDirectory(prefix="fattesh-")   # removed when the scan ends, also on Ctrl-C
            commit, err = clone(url, tmp.name + "/repo")
            if commit is None:
                tmp.cleanup()
                print("fattesh: clone failed: " + safe(err), file=sys.stderr)
                sys.exit(2)
            root = Path(tmp.name, "repo")
        try:
            results, files_read = scan_folder(root, rules, filerules, chain_rules)
        finally:
            if tmp:
                tmp.cleanup()
        if args.json:
            docs.append({"fattesh": VERSION, "target": safe(target), "commit": commit, "files_read": files_read, "skills": results})
        else:
            report(target, commit[:12], results, files_read)
        worst = max([worst] + [r["risk"] for r in results])
    if args.json:
        print(json.dumps(docs[0] if len(docs) == 1 else docs, indent=1))   # one valid JSON document, even for several targets
    sys.exit(1 if worst >= FAIL_AT else 0)


if __name__ == "__main__":   # run only from the shell; the tests import the functions without running a scan
    sys.stdout.reconfigure(errors="backslashreplace")              # a broken filename must not crash the report
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(2)
    except Exception as e:                                          # a crash must never look like "clean" (exit 0) or "risky" (exit 1)
        print("fattesh: NOT SCANNED, treat as dangerous: %s: %s" % (type(e).__name__, safe(str(e))), file=sys.stderr)
        sys.exit(2)
