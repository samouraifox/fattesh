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
import bisect
import bz2
import fnmatch
import io
import json
import lzma
import os
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unicodedata
import zipfile
import zlib
from pathlib import Path

VERSION = "0.4.2"
RULES = Path(__file__).resolve().parent / "rules.toml"          # loaded from the tool's own folder, never from the scanned one
MAX_READ = 64_000_000                                           # bytes read from one file (or unpacked from one archive); the rest is a blind spot
MAX_TEXT = 16_000_000                                           # bytes of a text file scanned line by line; the rest still gets the strings view
MAX_MEMBERS = 2_000                                             # files looked at inside one archive
MAX_TOTAL = 256_000_000                                         # bytes read in one scan: a hostile repo cannot exhaust memory
TAIL = 131_072                                                  # a zip end record sits in the last ~64 KB of a file
EXCERPT = 120                                                   # characters shown around a match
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
           b"Rar!\x1a\x07", b"(\xb5/\xfd", b"MSCF")                  # zip (also docx, jar, whl, .skill), gzip, bzip2, xz, 7z, rar, zstd, cab
TEXT_EXT = {".md", ".markdown", ".txt", ".rst", ".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts",
            ".rb", ".pl", ".php", ".ps1", ".bat", ".cmd", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg",
            ".html", ".htm", ".xml", ".svg", ".css", ".csv"}
DOCS = {".md", ".markdown", ".txt", ".rst", ".html", ".htm"}   # reference prose: it joins a chain only inside one file
CODE_COMMENTS = {".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".php", ".ps1", ".lua",
                 ".go", ".rs", ".java", ".c", ".h", ".cpp", ".yaml", ".yml", ".toml"}   # code: a comment line there never runs
JPEG_MARKERS = (0xE0, 0xE1, 0xE2, 0xDB, 0xEE, 0xC0, 0xC2, 0xC4, 0xFE)   # the segment that must follow FF D8 FF
QUICKTIME = (b"ftyp", b"moov", b"mdat", b"wide", b"free", b"skip", b"pnot")
LFS_HEADER = b"version https://git-lfs.github.com/spec/"
LFS_POINTER = re.compile(rb"version https://git-lfs\.github\.com/spec/v1\n(?:ext-\d+-\w+ sha256:[0-9a-f]{64}\n)*"
                         rb"oid sha256:[0-9a-f]{64}\nsize \d+\n?")      # the whole grammar of a real pointer, nothing else
GIT_OBJECT = re.compile(r"[0-9a-f]{38}|[0-9a-f]{62}|[0-9a-f]{64}|pack-[0-9a-f]{40,64}\.(pack|idx|rev|bitmap|keep|promisor|mtimes)")
NEWLINE = re.compile("\n")
PRINTABLE_RUN = re.compile(rb"[\x20-\x7e\t]{6,}")             # like strings(1): the readable text inside a binary file
PDF_STREAM = re.compile(rb"(?<!end)stream\r?\n")
PDF_TJ = re.compile(rb"\[((?:\((?:\\.|[^\\()]){0,500}\)|[^\]\(]){0,2000})\]\s*TJ")   # [(Ign) -20 (ore)] TJ: one word in pieces
PDF_STRING = re.compile(rb"\(((?:\\.|[^\\()]){0,500})\)")          # no "(" inside: a failed match cannot rescan the same bytes
RUN_TARGET = re.compile(r"(?<![\w./~${}*?\[\]-])[\w./~${}*?\[\]-]{1,200}\.[A-Za-z0-9]{1,8}")   # file names in a text (starts at a token edge: linear time)
EMPTY_QUOTES = re.compile(r"''|\"\"")                           # cu''rl
INNER_QUOTES = re.compile(r"(?<=\w)([\"'])(\w{0,20})\1(?=\w)")   # c"u"rl (a pair inside a word, not the ' of "don't")
LETTER_ESCAPE = re.compile(r"(?<=[A-Za-z])\\(?=[A-Za-z])")       # c\url
BLIND = ("symlink", "unreadable", "executable", "archive", "binary", "polyglot", "partly read", "document",
         "lfs pointer", "lfs script pointer", "compiled cache", "skill file not read")   # reasons that mean "not (fully) reviewed"

GITHUB = re.compile(r"^(?:https://github\.com/)?([A-Za-z0-9][\w.-]{0,99})/([A-Za-z0-9][\w.-]{0,99}?)(?:\.git)?/?$", re.ASCII)
TAGS = {cp: chr(cp - 0xE0000) for cp in range(0xE0020, 0xE007F)}   # U+E0041 -> "A": Unicode tag chars hide ASCII text
TAG_RUN = re.compile(r"[\U000E0000-\U000E007F]+")
SECRET = re.compile(r"sk-ant-[\w-]{20,}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|github_pat_\w{20,}|AKIA[0-9A-Z]{16}|xox[abp]-[\w-]{20,}")
ESCAPED = {"Cc", "Cf", "Co", "Cn", "Cs", "Zl", "Zp"}             # Unicode categories that must never reach the terminal raw
LOOKALIKE = {0x0430: "a", 0x0435: "e", 0x043E: "o", 0x0440: "p", 0x0441: "c", 0x0443: "y", 0x0445: "x", 0x0456: "i",
             0x0458: "j", 0x0455: "s", 0x04BB: "h", 0x0501: "d", 0x051B: "q", 0x051D: "w", 0x0410: "A", 0x0412: "B",
             0x0415: "E", 0x041A: "K", 0x041C: "M", 0x041D: "H", 0x041E: "O", 0x0420: "P", 0x0421: "C", 0x0422: "T",
             0x0425: "X", 0x0406: "I", 0x0408: "J", 0x0405: "S",                                           # Cyrillic
             0x03B1: "a", 0x03BF: "o", 0x03C1: "p", 0x03BD: "v", 0x03B9: "i", 0x03BA: "k", 0x03C4: "t", 0x03C5: "u",
             0x0391: "A", 0x0392: "B", 0x0395: "E", 0x0396: "Z", 0x0397: "H", 0x0399: "I", 0x039A: "K", 0x039C: "M",
             0x039D: "N", 0x039F: "O", 0x03A1: "P", 0x03A4: "T", 0x03A5: "Y", 0x03A7: "X",                  # Greek
             0x0585: "o", 0x057D: "u", 0x0570: "h", 0x0578: "n", 0x0581: "g", 0x0561: "w",                  # Armenian
             0x0131: "i", 0x0237: "j", 0x0251: "a", 0x0261: "g", 0x1D00: "a", 0x0299: "b", 0x1D04: "c", 0x1D05: "d",
             0x1D07: "e", 0x0262: "g", 0x029C: "h", 0x026A: "i", 0x1D0A: "j", 0x1D0B: "k", 0x029F: "l", 0x1D0D: "m",
             0x0274: "n", 0x1D0F: "o", 0x1D18: "p", 0x0280: "r", 0xA731: "s", 0x1D1B: "t", 0x1D1C: "u", 0x1D20: "v",
             0x1D21: "w", 0x028F: "y", 0x1D22: "z"}                                                         # Latin small capitals


def char_class(cps):                                            # a regex class [..] from a sorted list of code points
    parts, start = [], None
    for i, cp in enumerate(cps):
        start = cp if start is None else start
        if i + 1 == len(cps) or cps[i + 1] != cp + 1:
            parts.append("\\U%08X" % start if start == cp else "\\U%08X-\\U%08X" % (start, cp))
            start = None
    return re.compile("[" + "".join(parts) + "]")


# Every format character and combining mark in Unicode, plus the blank Hangul fillers and NUL: all of them draw nothing
HIDDEN = char_class(sorted({cp for cp in range(0x110000) if unicodedata.category(chr(cp)) in ("Cf", "Mn", "Me")}
                           | {0x00, 0x115F, 0x1160, 0x3164, 0xFFA0}))


# 2a. Do the first bytes prove a media format? Strong signatures count for any media name, short ones only for their own extension
def strong_media(h, size):
    riff = h[:4] == b"RIFF" and h[8:12] in (b"WEBP", b"WAVE", b"AVI ") and int.from_bytes(h[4:8], "little") + 8 in (size, size + 1)
    return (h.startswith(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")             # the PNG signature and the IHDR chunk that must follow it
            or (h[:3] == b"\xff\xd8\xff" and len(h) > 3 and h[3] in JPEG_MARKERS)
            or riff or h[4:8] == b"ftyp" or h.startswith(b"OggS\x00") or h.startswith(b"fLaC")
            or h.startswith(b"\x1a\x45\xdf\xa3") or h[:4] in (b"wOFF", b"wOF2", b"OTTO", b"ttcf", b"II*\x00", b"MM\x00*"))


def is_media(h, ext, size):
    if ext not in MEDIA:
        return False
    if strong_media(h, size):                                   # a JPEG saved as .png is still an image
        return True
    if ext == ".gif":
        return h[:6] in (b"GIF87a", b"GIF89a")
    if ext == ".ico":
        return h.startswith(b"\x00\x00\x01\x00")
    if ext == ".bmp":
        return h.startswith(b"BM") and int.from_bytes(h[14:18], "little") in (12, 40, 52, 56, 108, 124)   # a real DIB header size
    if ext == ".mp3":
        return (h.startswith(b"ID3") and h[3:4] in (b"\x02", b"\x03", b"\x04")) or (len(h) > 1 and h[0] == 0xFF and h[1] & 0xE0 == 0xE0)
    if ext == ".aac":
        return len(h) > 1 and h[0] == 0xFF and h[1] & 0xF6 == 0xF0
    if ext == ".flac":
        return h.startswith(b"ID3") and b"fLaC" in h[:4096]     # a FLAC file may start with an ID3 tag
    if ext in (".mov", ".mp4", ".m4v", ".m4a", ".heic", ".avif"):
        return h[4:8] in QUICKTIME
    if ext in (".ttf", ".otf"):
        return h[:4] in (b"\x00\x01\x00\x00", b"true") and 0 < int.from_bytes(h[4:6], "big") <= 64   # "true" is also a shell command
    if ext == ".pdf":
        return h.startswith(b"%PDF-")
    return False


# 2b. Name a file from its bytes: text, media, document, polyglot, executable, archive or binary
def sniff(data, end, ext, size):
    head = data[:512]
    if head.startswith(EXECUTABLE) or ext in CODE_EXT:              # compiled code, or a pickle (it runs code when it is loaded)
        return "executable"
    if head.startswith(ARCHIVE) or head[257:262] == b"ustar":       # zip, gzip, tar...
        return "archive"
    if is_media(data[:4096], ext, size):
        if b"PK\x05\x06" in end or b"PK\x06\x06" in end:               # a real image with a zip at its end: python3 <file> runs the zip
            return "polyglot: a media file with a zip archive inside"
        if ext == ".pdf":
            return "document: a PDF, the model can read its text"
        if b"\x00" in data[:8192]:                                  # real images, sounds and fonts all hold NUL bytes early
            return "media"
        return "text"                                               # a media signature in front of plain text: a disguise
    if b"\x00" in data[:8192]:                                      # a NUL byte in the first 8 KB = not text
        return "binary"
    return "text"


# 2c. UTF-16: real Latin UTF-16 has a NUL in every high byte; a script with a few NULs or a fake mark does not
def ascii_like(b):
    stripped = b.replace(b"\x00", b"")
    return sum(32 <= c < 127 or c in (9, 10, 13) for c in stripped) >= 0.9 * max(len(stripped), 1)


def fake_utf16(body, codec):                                    # a UTF-16 mark in front of text that is not UTF-16
    sample = body[:8192]
    high = sample[1::2] if codec == "utf-16-le" else sample[0::2]
    return bool(sample) and ascii_like(sample) and high.count(0) < 0.8 * max(len(high), 1)


def utf16_guess(data):                                          # UTF-16 text without a mark
    sample = data[:8192]
    sample = sample[:len(sample) // 2 * 2]
    if len(sample) < 8:
        return None
    even, odd = sample[0::2].count(0), sample[1::2].count(0)
    if ascii_like(sample) and max(even, odd) < 0.3 * (len(sample) // 2):
        return None                                             # ASCII text with a few NUL bytes: a script hiding behind NULs
    for codec in (("utf-16-le", "utf-16-be") if odd >= even else ("utf-16-be", "utf-16-le")):
        try:
            text = sample.decode(codec)
        except UnicodeDecodeError:
            continue
        controls = sum(1 for c in text if (ord(c) < 32 and c not in "\t\r\n") or 0x7F <= ord(c) < 0xA0)
        if controls <= len(text) // 100:
            return codec
    return None


def strings(*chunks):                                           # the readable ASCII runs, one per line
    return "\n".join(m.group().decode("ascii") for c in chunks for m in PRINTABLE_RUN.finditer(c))


# 2d. The text inside the compressed streams of a PDF
def pdf_text(data):
    out, budget, pos = [], MAX_READ, 0
    while budget > 0:
        m = PDF_STREAM.search(data, pos)
        if not m:
            break
        stop = data.find(b"endstream", m.end())
        if stop < 0:
            break
        raw = data[m.end():stop]
        try:
            raw = zlib.decompressobj().decompress(raw, budget)  # FlateDecode, the usual filter, with a size budget
        except zlib.error:
            pass                                                # another filter: keep the bytes as they are
        budget -= len(raw)
        out.append(raw)
        pos = stop + 9
    streams = b"\n".join(out)
    pieces = b"\n".join(b"".join(PDF_STRING.findall(arr)) for arr in PDF_TJ.findall(streams))   # [(Ign) -20 (ore)] TJ -> Ignore
    return strings(streams, pieces)


# 2e. The files inside an archive, unpacked in memory with a byte budget: a zip bomb stops at the budget
def unpack(data):
    if data.startswith(b"\x1f\x8b"):
        d = zlib.decompressobj(31)                              # gzip
    elif data.startswith(b"BZh"):
        d = bz2.BZ2Decompressor()
    elif data.startswith(b"\xfd7zXZ\x00"):
        d = lzma.LZMADecompressor()
    else:
        d = None
    inner, complete = (d.decompress(data, MAX_READ), d.eof) if d else (data, True)
    members, links, budget = [], [], MAX_READ
    if inner[257:262] == b"ustar":
        with tarfile.open(fileobj=io.BytesIO(inner), mode="r:") as t:
            for i, m in enumerate(t):
                if i >= MAX_MEMBERS or budget <= 0:
                    return members, links, False
                if m.issym() or m.islnk():
                    links.append((m.name, m.linkname))
                elif m.isfile():
                    b = t.extractfile(m).read(budget)
                    budget -= len(b)
                    members.append((m.name, b, m.size))
    elif inner.startswith(b"PK") or b"PK\x05\x06" in inner[-TAIL:]:
        end = inner.rfind(b"PK\x05\x06", max(0, len(inner) - TAIL))   # zipfile loads the whole directory at once: check its size first
        if end < 0 or b"PK\x06\x06" in inner[-TAIL:] or int.from_bytes(inner[end + 10:end + 12], "little") > MAX_MEMBERS:
            return [], [], False                                # zip64 or more than 2,000 entries: a directory bomb, not unpacked
        with zipfile.ZipFile(io.BytesIO(inner)) as z:
            for i, info in enumerate(z.infolist()):
                if i >= MAX_MEMBERS or budget <= 0:
                    return members, links, False
                if info.is_dir():
                    continue
                try:
                    with z.open(info) as m:
                        b = m.read(budget)
                except (RuntimeError, NotImplementedError, zipfile.BadZipFile, zlib.error, EOFError, OSError):
                    complete = False                            # an encrypted or broken member
                    continue
                budget -= len(b)
                if stat.S_ISLNK(info.external_attr >> 16):      # a symlink stored in the zip
                    links.append((info.filename, b.decode("utf-8", errors="replace")))
                else:
                    members.append((info.filename, b, info.file_size))
    elif d:
        members.append(("(content)", inner, len(inner)))       # one compressed file, not an archive of files
    else:
        return [], [], False
    return members, links, complete


# 2f. A symlink is described, never opened. "Outside" is decided on the fully resolved path, through every link in the chain.
def link_reason(path, root_real):
    target = os.readlink(path)
    real = os.path.realpath(path)                               # resolves link after link with lstat/readlink, never opens the end
    inside = os.path.commonpath([real, root_real]) == root_real
    return ("symlink -> " if inside else "symlink outside -> ") + target


# 2g. Decide how to scan the bytes of one file, or of one file inside an archive
def add_bytes(rel, ext, data, end, size, files, skipped, path=None, depth=0):
    if path is not None and ".git" in Path(rel).parts and data[:4] in (b"DIRC", b"CGPH", b"MIDX"):
        return                                                  # git's own index and commit graphs, proven by their bytes
    if data.startswith(LFS_HEADER):                             # a real LFS pointer is tiny and strict; anything else is a disguise
        if size < 1024 and LFS_POINTER.fullmatch(data):
            script = ext in TEXT_EXT or os.path.basename(rel) == "SKILL.md"
            skipped.append((rel, ("lfs script pointer" if script else "lfs pointer") + ": the real file was not downloaded"))
            return
        skipped.append((rel, "mismatch: a Git LFS header on a file that is not an LFS pointer"))

    bom = {b"\xff\xfe": "utf-16-le", b"\xfe\xff": "utf-16-be"}.get(data[:2])
    body = data[2:] if bom else data
    kind = sniff(body, end, ext, size)
    codec = None
    if bom and kind in ("text", "binary"):
        codec, kind = bom, "text"
        if fake_utf16(body, bom):
            skipped.append((rel, "mismatch: a UTF-16 mark in front of text that is not UTF-16"))
    elif bom:
        skipped.append((rel, "mismatch: a UTF-16 mark in front of %s content" % kind.split(":")[0]))
    elif kind == "binary" and (ext in TEXT_EXT or ext == ""):
        codec = utf16_guess(body)
        kind = "text" if codec else kind
    if path is not None and ext in (".pyc", ".pyo") and path.parent.name == "__pycache__":
        source = Path(path.parent.parent, path.name.split(".")[0] + ".py")
        if not int.from_bytes(data[4:8], "little") & 1 and source.is_file():   # timestamp-based and next to its .py
            kind = "compiled cache: Python can run it instead of " + source.name

    content = kind.split(":")[0]                                # the name says one thing, the bytes another
    if ext in MEDIA and kind == "text" and data.strip():
        skipped.append((rel, "mismatch: text in a %s file" % ext))
    elif (ext in MEDIA or ext in TEXT_EXT or data.startswith(b"#!")) and content in ("executable", "archive", "binary"):
        skipped.append((rel, "mismatch: a %s name on %s content" % (ext or "script", content)))

    rest = body
    if kind == "text":
        files.append((rel, body[:MAX_TEXT].decode(codec or "utf-8", errors="replace"), "text"))
        rest = body if codec else body[MAX_TEXT:]               # a UTF-16 mark may be fake: read those bytes as ASCII too
    runs = strings(rest, rest.replace(b"\x00", b"")) if rest else ""   # bash drops NUL bytes, so the strings view drops them too
    if content == "document":
        runs += "\n" + pdf_text(body)
    if runs.strip():
        files.append((rel, runs, "strings"))                    # a type never means "unread": the readable text inside is scanned

    if content in ("archive", "polyglot") and depth == 0:       # look inside: zip, tar, gzip, bzip2, xz, and a zip glued to media
        try:
            members, links, complete = unpack(body)
        except Exception:                                       # a broken or hostile archive must not stop the scan
            members, links, complete = [], [], False
        for name, mdata, msize in members:
            add_bytes(rel + "!" + name, os.path.splitext(name)[1].lower(), mdata, mdata[-TAIL:], msize, files, skipped, depth=1)
        for name, target in links:
            outside = target.startswith("/") or ".." in target.split("/")
            skipped.append((rel + "!" + name, ("symlink outside -> " if outside else "symlink -> ") + target))
        if content == "archive":
            kind = "unpacked archive: %d files scanned" % len(members) if complete else "archive: not fully unpacked (encrypted, nested, too big or broken)"
    if kind not in ("text", "media"):
        skipped.append((rel, kind))
    if size > len(data):
        skipped.append((rel, "partly read: first %d of %d bytes" % (len(data), size)))
        if end:
            files.append((rel, strings(end, end.replace(b"\x00", b"")), "strings"))   # the end of a huge file is read too


# 2h. Read one regular file
def read_file(path, rel, files, skipped, budget):
    if budget[0] <= 0:                                          # the whole scan read its limit: the rest is listed, not read
        skipped.append((rel, "partly read: the scan's 256 MB budget was used up before this file"))
        return
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):                        # a FIFO or a device never ends: report it, never open it
            skipped.append((rel, "unreadable: not a regular file"))
            return
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as f:
            data = f.read(min(MAX_READ, budget[0]))             # the whole file, up to 64 MB and within the scan budget
            end = data[-TAIL:]
            if st.st_size > len(data):                          # a bigger file: also read its end, for the zip check
                f.seek(max(0, st.st_size - TAIL))
                end = f.read(TAIL)
    except OSError as e:                                        # no permission, a file that vanished: a blind spot, not a crash
        skipped.append((rel, "unreadable: " + (e.strerror or str(e))))
        return
    budget[0] -= len(data)
    add_bytes(rel, path.suffix.lower(), data, end, st.st_size, files, skipped, path=path)


# 2. Walk the folder: collect what can be read, report everything else
def walk(root, clone=False):
    files = []      # (path, text, mode): mode is "text" (line numbers) or "strings" (readable runs of a binary)
    skipped = []    # (path, reason): not (fully) read, or lying about its type
    budget = [MAX_TOTAL]                                        # bytes left to read in this scan
    root_real = os.path.realpath(root)

    def onerror(e):                                             # a folder that cannot be listed is a blind spot, never silence
        if os.path.realpath(e.filename) == root_real:
            raise e                                             # the target itself cannot be read: NOT SCANNED, exit 2
        skipped.append((os.path.relpath(e.filename, root), "unreadable: " + (e.strerror or str(e))))

    todo = []                                                   # (priority, size, rel, path): read SKILL.md first, then small files
    for dirpath, dirnames, filenames in os.walk(root, onerror=onerror):
        keep = []
        for d in dirnames:
            path = Path(dirpath, d)
            if path.is_symlink():                               # a link to a folder: report it, never enter it
                skipped.append((str(path.relative_to(root)), link_reason(path, root_real)))
            elif not (clone and d == ".git" and dirpath == os.fspath(root)):   # only the .git of fattesh's own clone is skipped
                keep.append(d)
        dirnames[:] = keep
        in_git = ".git" in Path(dirpath).relative_to(root).parts
        for name in filenames:
            path = Path(dirpath, name)
            rel = str(path.relative_to(root))
            if path.is_symlink():                               # a link can point at ~/.ssh/id_rsa: report it, never open it
                skipped.append((rel, link_reason(path, root_real)))
            elif not (in_git and GIT_OBJECT.fullmatch(name)):   # git objects and packs: compressed history, not the skill
                try:
                    size = os.lstat(path).st_size
                except OSError:
                    size = 0                                    # read_file() reports the error
                todo.append((name != "SKILL.md", size, rel, path))
    for _, _, rel, path in sorted(todo):                        # junk padding cannot push the real files past the budget
        read_file(path, rel, files, skipped, budget)
    return files, skipped


# 3. Group the files by skill: a skill is a folder with a SKILL.md; loose files form the "(repo)" unit
def owner(rel, skills):
    for d in skills:                                            # longest skill folder first, so nested skills win
        if d == "" or rel.startswith(d + "/"):
            return d or "."
    return LOOSE


def units(files, skipped):
    names = [entry[0] for entry in files + skipped]             # a SKILL.md that is a link or unreadable still makes a skill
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
    out, mark = [], False
    for c in s:
        cp, cat = ord(c), unicodedata.category(c)
        if c == "\x09":
            out.append(" ")
        elif cat in ESCAPED or 0xFE00 <= cp <= 0xFE0E or 0xE0100 <= cp <= 0xE01EF or (cat == "Mn" and mark):
            out.append("<U+%04X>" % cp)                         # a bidi override, an ESC sequence or a pile of marks becomes visible text
        else:
            out.append(c)
        mark = cat == "Mn"
    return "".join(out)


# 5. Normalize text before matching, so the rules also read what is hidden
def normalize(text):
    if text.isascii():                                          # plain ASCII hides nothing but NUL bytes: skip the Unicode work
        return text.replace("\x00", "")
    text = text.translate(TAGS)                                 # tag-hidden text becomes plain ASCII
    text = unicodedata.normalize("NFKD", text)                  # fullwidth, math letters, accents: split into plain letters and marks
    text = HIDDEN.sub("", text)                                 # format chars, combining marks and NUL can no longer split a keyword
    return text.translate(LOOKALIKE)                            # Cyrillic, Greek and other lookalikes -> Latin


def shell_view(text):                                           # what a shell would see: quotes and backslashes inside a word are gone
    lines = text.split("\n")
    i = 0
    while i < len(lines) - 1:
        j = i
        while lines[i].endswith("\\") and j + 1 < len(lines):   # a backslash-newline joins two lines; the line count stays the same
            j += 1
            lines[i], lines[j] = lines[i][:-1] + lines[j], ""
        i = j + 1
    text = EMPTY_QUOTES.sub("", "\n".join(lines))
    return LETTER_ESCAPE.sub("", INNER_QUOTES.sub(r"\2", text))


# 6. Load the signature database
def load_rules():
    with open(RULES, "rb") as f:
        db = tomllib.load(f)
    for r in db["rule"]:
        r["rx"] = re.compile(r["pattern"], re.M)
        if "prefilter" in r:                                    # trigger words: the full pattern runs only on lines that hold one
            r["pre"] = re.compile(r["prefilter"], re.M)
    return db["rule"], db.get("filerule", []), db.get("chain", [])


# 7. Scan one skill: every rule over every file, one finding per (rule, file, line)
def finding(rule, file, line, excerpt, part, match="", comment=False):
    return {"rule": rule["id"], "weight": rule["weight"], "file": safe(file), "line": line, "part": part,
            "excerpt": safe(excerpt[:EXCERPT]).strip(), "match": safe(match[:300]), "comment": comment,
            "why": rule["why"], "like": rule["like"]}


def matches(rule, hay):                                         # (line number, line start, line end, match start, match end)
    if "pre" in rule:                                           # a costly rule: run it only in a window around each trigger word
        breaks = [m.start() for m in NEWLINE.finditer(hay)]     # (a minified file is one huge line: a whole-line scan would be slow)
        windows = []
        for t in rule["pre"].finditer(hay):
            n = bisect.bisect_left(breaks, t.start())           # the trigger's line: 0-based
            start = breaks[n - 1] + 1 if n else 0
            stop = breaks[n] if n < len(breaks) else len(hay)
            lo, hi = max(start, t.start() - 80), min(stop, t.end() + 1000)
            if windows and lo <= windows[-1][1] and windows[-1][2] == n:
                windows[-1][1] = max(windows[-1][1], hi)        # overlapping windows on one line: scan the bytes once
            else:
                windows.append([lo, hi, n, start, stop])
        for lo, hi, n, start, stop in windows:
            for m in rule["rx"].finditer(hay, lo, hi):
                yield n + 1, start, stop, m.start(), m.end()
        return
    line, pos = 1, 0
    for m in rule["rx"].finditer(hay):
        line += hay.count("\n", pos, m.start())                 # count newlines only since the last match: cheap
        pos = m.start()
        start = hay.rfind("\n", 0, m.start()) + 1
        stop = hay.find("\n", m.end())
        yield line, start, stop if stop >= 0 else len(hay), m.start(), m.end()


def scan(unit, rules, filerules):
    found = {}                                                  # (rule, file, line) -> finding; a dict dedupes for free
    for rel, raw, mode in unit["files"]:
        code = mode == "text" and os.path.splitext(rel)[1].lower() in CODE_COMMENTS
        raw = raw.removeprefix("\U0000FEFF")                    # a BOM at the start of a file is normal
        norm = normalize(raw)
        views = {"raw": raw, "norm": norm}
        if mode == "text":
            shell = shell_view(norm)
            if shell != norm:                                   # keep only the lines the shell view changed; the rest stays blank
                views["shell"] = "\n".join(s if s != n else "" for s, n in zip(shell.split("\n"), norm.split("\n")))
        for rule in rules:
            for view, hay in views.items():
                if (view == "raw") != rule.get("raw", False):
                    continue                                    # hide-* rules read the raw text, the others the normalized views
                if (view == "raw" and mode == "strings") or (view == "shell" and rule["id"].startswith("hijack")):
                    continue                                    # binary bytes are not "invisible characters"; quotes matter for orders
                for line, start, stop, a, b in matches(rule, hay):
                    where = line if mode == "text" else 0       # inside a binary, a line number means nothing
                    head = hay[start:min(a, start + 200)].lstrip()   # a comment marker at the start of the line means a comment
                    comment = code and head.startswith(("#", "//", "/*", "*", "--")) and not head.startswith("#!")
                    found.setdefault((rule["id"], rel, where),   # the excerpt shows the text around the match (small slices only)
                                     finding(rule, rel, where, hay[max(start, a - 40):min(stop, a + EXCERPT)], mode, hay[a:min(b, a + 300)], comment))
    for rel, reason in unit["skipped"]:
        for rule in filerules:
            if reason.startswith(rule["match"]):
                found[(rule["id"], rel, 0)] = finding(rule, rel, 0, reason, "file")
    return sorted(found.values(), key=lambda f: (-f["weight"], f["file"], f["line"]))


# 8. Chains: two weak signals together are one strong signal (read secrets + send them out)
def same_file(pool, needs):                                     # the run command must name the very file that lies about its type
    liars = {os.path.basename(f["file"]) for f in pool if f["rule"] in needs[0]}
    targets = {os.path.basename(t) for f in pool if f["rule"] in needs[1] for t in RUN_TARGET.findall(f["match"])}
    return any(fnmatch.fnmatchcase(liar, t) for liar in liars for t in targets)


def complete(pool, needs):                                      # one finding for every group of the chain?
    ids = {f["rule"] for f in pool}
    return all(ids & set(group) for group in needs)


def chains(findings, chain_rules, extra=()):
    pool = [f for f in findings + list(extra) if not f["comment"]]   # a code comment never runs: it is no half of a stealer
    out = []
    for c in chain_rules:
        if not complete(pool, c["needs"]):
            continue
        in_one_file = any(complete([f for f in pool if f["file"] == name], c["needs"]) for name in {f["file"] for f in pool})
        core = [f for f in pool if os.path.basename(f["file"]) == "SKILL.md" or os.path.splitext(f["file"])[1].lower() not in DOCS]
        if c.get("scope") == "file":
            ok = in_one_file                                    # hidden text and the order it hides live in the same file
        else:
            ok = in_one_file or complete(core, c["needs"])      # or across SKILL.md and scripts, never across two reference docs
        if ok and c.get("same_file"):
            ok = same_file(pool, c["needs"])
        if ok:
            ids = {f["rule"] for f in pool}
            out.append(finding(c, "", 0, "rules: " + " + ".join(i for g in c["needs"] for i in g if i in ids), "chain"))
    return findings + out


# 9. Score: noisy-OR over the best weight per rule. A finding can never lower the risk.
def score(findings, unit):
    best = {}
    for f in findings:
        best[f["rule"]] = max(best.get(f["rule"], 0), f["weight"])
    clean = 1.0                                                 # chance that every finding is a false alarm
    for w in best.values():
        clean *= 1 - w
    risk = round(100 * (1 - clean))
    if best and max(best.values()) < 0.75:                      # many unrelated HIGH hits (a big doc that quotes attacks)
        risk = min(risk, 79)                                    # never reach DANGEROUS without one critical signal or a chain
    if risk >= 50:
        confidence = round(100 * max(best.values()))            # how strong the best evidence is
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
    counts, rels = {}, set()
    for rel, reason in skipped:
        if reason.startswith(BLIND):
            kind = reason.split(":")[0].split(" ->")[0]         # "symlink outside -> x" -> "symlink outside"
            counts[kind] = counts.get(kind, 0) + 1
            rels.add(rel)
    return counts, len(rels)


def scan_folder(root, rules, filerules, chain_rules, clone=False):
    files, skipped = walk(root, clone)
    groups = units(files, skipped)
    for name, unit in groups.items():                           # a skill whose SKILL.md was not read as text cannot be vouched for
        md = "SKILL.md" if name == "." else name + "/SKILL.md"
        if name != LOOSE and md not in {rel for rel, _, mode in unit["files"] if mode == "text"}:
            unit["skipped"].append((md, "skill file not read: its SKILL.md is not plain text"))
    scanned = {name: scan(unit, rules, filerules) for name, unit in groups.items()}
    loose = scanned.get(LOOSE, [])
    results = []
    for name, unit in sorted(groups.items()):
        named = {os.path.basename(t) for rel, text, mode in unit["files"] if mode == "text" for t in RUN_TARGET.findall(text)}
        extra = [] if name == LOOSE else [f for f in loose if os.path.basename(f["file"]) in named]   # only loose files the skill names
        findings = chains(scanned[name], chain_rules, extra)
        findings.sort(key=lambda f: (-f["weight"], f["file"], f["line"]))   # strongest evidence first
        risk, confidence, verdict = score(findings, unit)
        if name == LOOSE and not findings:
            continue                                            # loose files with nothing to say: no block
        counts, n = blind_spots(unit["skipped"])
        results.append({"skill": "(repo)" if name == LOOSE else safe(name), "unit": "loose" if name == LOOSE else "skill",
                        "risk": risk, "confidence": confidence, "verdict": verdict,
                        "files_read": len({rel for rel, _, mode in unit["files"] if mode == "text"}), "findings": findings,
                        "blind_spots": counts, "files_not_checked": n,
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
            where = {"text": "%s:%d" % (f["file"], f["line"]), "strings": f["file"] + " (inside)",
                     "file": f["file"], "chain": "chain"}[f["part"]]
            print("  %-9s %-26s %-28s %s" % (label(f["weight"]), f["rule"], where, f["excerpt"]))
            print("            why   " + f["why"])
            print("            like  " + f["like"])
        for rule, n in shown.items():
            if n > SHOW:
                print("  (%s: %d more, full list with --json)" % (rule, n - SHOW))
        if r["files_not_checked"]:
            parts = ", ".join("%d %s" % (n, kind) for kind, n in sorted(r["blind_spots"].items()))
            print("  not checked: %d files (%s)" % (r["files_not_checked"], parts))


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
    except (OSError, subprocess.TimeoutExpired) as e:            # no git, or a repo too big to clone in 2 minutes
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
            results, files_read = scan_folder(root, rules, filerules, chain_rules, clone=tmp is not None)
        finally:
            if tmp:
                tmp.cleanup()
        worst = max([worst] + [r["risk"] for r in results])
        if not args.json:
            report(target, commit[:12], results, files_read)
            continue
        used = {}                                               # each rule's why / like once, not in every finding
        for r in results:
            for f in r["findings"]:
                used[f["rule"]] = {"weight": f["weight"], "why": f.pop("why"), "like": f.pop("like")}
        docs.append({"fattesh": VERSION, "target": safe(target), "commit": commit, "files_read": files_read,
                     "skills": results, "rules": used})
    if args.json:
        print(json.dumps(docs[0] if len(docs) == 1 else docs, indent=1))   # one valid JSON document, even for several targets
    sys.exit(1 if worst >= FAIL_AT else 0)


if __name__ == "__main__":   # run only from the shell; the tests import the functions without running a scan
    sys.stdout.reconfigure(errors="backslashreplace")          # a broken filename must not crash the report
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(2)
    except Exception as e:                                      # a crash must never look like "clean" (exit 0) or "risky" (exit 1)
        print("fattesh: NOT SCANNED, treat as dangerous: %s: %s" % (type(e).__name__, safe(str(e))), file=sys.stderr)
        sys.exit(2)
