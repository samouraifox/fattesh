# How fattesh works, function by function

`fattesh.py` reads top to bottom in numbered steps. Each step is one function.

## 1. Imports and constants

Standard library only. The important constants:

- `RULES`: the path of `rules.toml`, built from the script's own folder (`__file__`). The tool never loads rules from the folder it scans, so a malicious repo cannot ship an empty rule file.
- `MAX_READ`, `MAX_TEXT`: a file is read whole up to 64 MB; text is scanned line by line up to 16 MB, and past that its readable runs are still scanned. Bytes past 64 MB are a blind spot.
- `MAX_TOTAL`, `MAX_UNPACK`: one scan reads at most 256 MB from disk and unpacks at most 128 MB (archives, PDF streams, git objects). Two separate budgets, so a tiny bomb that unpacks to gigabytes cannot push the real files out of the read budget.
- `MEDIA`, `EXECUTABLE`, `CODE_EXT`, `ARCHIVE`, `TEXT_EXT`: names that promise a type, and the first bytes that prove one.
- `HIDDEN`: every format character and combining mark in Unicode (computed at start-up from `unicodedata`, about 2,200 code points), plus the blank Hangul fillers and NUL. They draw nothing on screen.
- `TAGS`: maps each Unicode tag character (U+E0020 to U+E007E) to the ASCII character it hides. U+E0041 hides "A".
- `LOOKALIKE`: Cyrillic, Greek, Armenian, Coptic and Cherokee letters, and Latin oddities (small capitals, iota, the dental click), that look like plain Latin letters, mapped to them.
- `SECRET`: shapes of real API keys (`sk-ant-...`, `ghp_...`, `AKIA...`). They are redacted before printing.

All of these characters are written as escapes (`\U0000202E`) in the source. A test checks that no source file contains a raw invisible character: a security tool must not hide anything from its own reader.

## 2. `walk()`, `read_file()`, `add_bytes()`

The rule behind this step: **a file type never means "unread"**.

- **Folders.** A folder that cannot be listed is an `unreadable` blind spot; if the target itself cannot be listed, the scan stops with NOT SCANNED and exit 2. Only the `.git` of the clone fattesh made itself is skipped. A `.git` folder in a local or zipped skill comes from its author, so all of it is read: config and hooks as text, the index and the packs as readable runs, loose objects unpacked first. A file counts as git's own only when its path and its first bytes both say so, and even then it is read, never skipped.
- **Symlinks** are never opened. The tool reads the link text and resolves the whole chain with `realpath` (which never opens the end). A link that ends outside the scanned folder is a strong finding.
- **Special files.** A FIFO or a device is never opened. Every file is opened with `O_NOFOLLOW | O_NONBLOCK` and read whole, up to 64 MB.
- **The type comes from the bytes, checked against the name** (`sniff()`, `is_media()`). Long signatures that cannot start a script (PNG with its IHDR chunk, JPEG, RIFF with a matching size, MP4, Ogg, FLAC, WebM, fonts, TIFF) count for any media name, so a JPEG saved as `.png` is still an image. Short ones (`GIF89a`, `BM`, `true`, an MP3 frame sync) count only for their own extension and are checked further. A media signature with no NUL byte in the first 8 KB is text in disguise. A PNG must also end where its chunks say it ends (`png_complete()`): a script after the header, or glued after the image, is a mismatch.
- **Lies are reported as `mismatch`**: text in a `.png`, a program or archive named `.png` or `.sh`, a Git LFS header on a file that is not a real pointer, a UTF-16 mark in front of text that is not UTF-16.
- **Everything is scanned as text anyway.** Text files are decoded (UTF-8 or UTF-16). For every other file, the readable ASCII runs (like `strings`) are scanned, once as they are and once with NUL bytes removed, because bash drops NUL bytes too.
- **Archives are opened in memory** (`unpack()`): zip (and docx, jar, whl, `.skill` packages), tar, gzip, bzip2 and xz. Each file inside goes through the same steps and is reported as `archive.zip!path`. Nested archives and encrypted members stay blind spots.
  - A gzip, bzip2 or xz file can hold several streams one after the other, and tar and gunzip read them all, so `inflate()` unpacks every stream.
  - A zip is found by its end record, so a zip behind a prefix (or after a long text) is a polyglot: `python3 file` runs it. It is unpacked too.
  - When `tarfile` stops at a broken header, the bytes after it are scanned raw, because GNU tar skips the header and reads on.
  - Budgets: 64 MB per file, 2,000 entries per archive (the zip directory is checked before `zipfile` reads it), and the scan-wide unpack budget. When a budget runs out, the rest is a blind spot with its reason.
- **PDFs** (`pdf_text()`): a stream starts only after its dictionary (`>> stream`), so a `% stream` comment cannot fake one. The FlateDecode, ASCIIHexDecode and ASCII85Decode filters are undone in their order. Literal and `<hex>` strings are decoded, and the strings of one text block are joined into one line: the pieces of `[(Ign) -20 (ore)] TJ` without a space, unless the gap is wide enough to be one. One left-to-right token pass (`pdf_lines()`), so a hostile stream cannot make it slow.

Returns `files` (path, text, mode) and `skipped` (path, reason). The mode is `text` (with line numbers) or `strings` (readable runs of a binary).

## 3. `units()` and `owner()`

A skill is a folder that contains a `SKILL.md`. Each file belongs to the deepest skill folder above it. Files outside every skill go to a unit called `(repo)`, shown only when it has findings. A `SKILL.md` inside an archive does not start a new skill: the archive belongs to the skill that ships it. Each unit gets its own score, so one bad skill in a repo of twenty is easy to see.

## 4. `safe(s)`

Every string that came from the target goes through `safe()` before it is printed:

1. Known secret shapes become `[REDACTED]`.
2. Runs of tag characters become `<hidden:...>` with the decoded text, so you see the hidden order.
3. Control, format, private-use and other non-printing characters become `<U+XXXX>`. Without this, a file could send an escape code that clears your terminal line and hides its own finding.

## 5. `normalize(text)`

Prepares the text for matching, so that hiding tricks fail:

1. Plain ASCII text skips the Unicode work (only NUL bytes are removed).
2. Tag characters are translated to ASCII. The rules then read the hidden text like normal text.
3. NFKD splits fullwidth letters, math letters and accented letters into plain letters and marks.
4. Every format character, combining mark and NUL is deleted. "ig<U+200B>nore", "i<U+0336>gnore" and "<U+00ED>gnore" all become "ignore".
5. Cyrillic, Greek, Armenian and small-capital look-alikes are mapped to Latin.

Newlines are never changed, so line numbers stay correct.

`shell_view()` adds what a shell would see: `cu''rl`, `c"u"rl`, `"cu"rl`, `cu"rl"`, `$'\x63url'`, `cu${IFS:0:0}rl`, `c\url` and a backslash-newline all become `curl`, and `~/".ssh"/` becomes `~/.ssh/`. Prose keeps its apostrophes: a quote is removed only when it touches a word and holds no space. Only the lines it changes are scanned again, and the `hijack-*` rules skip it (quotes matter for them).

## 6. `load_rules()`

Reads `rules.toml` with `tomllib` and compiles each pattern once. There are three kinds of entries:

- `[[rule]]`: a regex over the text.
- `[[filerule]]`: a finding for a file that was not read, or that lies about its type. Each reason from `walk()` matches exactly one file rule (a test checks this).
- `[[chain]]`: a combination of rules.

## 7. `scan(unit, rules, filerules)`

Runs every rule over every file of one unit.

- `hide-*` rules have `raw = true`: they look at the raw text, because the invisible characters are the evidence. Every other rule looks at the normalized text.
- The readable runs of a binary file only get the plain-text rules: binary bytes are not "invisible characters".
- A costly rule can have a `prefilter` of trigger words; the full pattern then runs only in a window around each trigger (`matches()`), which keeps a 3 MB minified one-line file fast.
- A hit on a comment line of a code file is still reported, but it cannot be half of a chain: a comment never runs. Each language has its own markers (`#` for Python and shell, `//` and `/*` for JavaScript, `--` for Lua), because `--1 or os.system(...)` is code in Python. In Markdown every line counts, because the model reads headings as instructions.
- Inside a binary or at the end of a big file, a line number means nothing, so the report shows `(inside)` or `(end)` instead.
- The line number is found by counting newlines between matches.
- Findings go into a dict keyed by (rule, file, line), so one line gives one finding per rule.

## 8. `chains()`

A chain fires when at least one rule of each group in `needs` has fired, and the pieces are close enough to belong together:

- **Hidden text + an order** (`scope = "file"`): both in the same file. The hidden part is where the order lives.
- **Collect secrets + send them out**, **a lure + a download-and-run**: in one file, or across `SKILL.md` and its scripts, plus at most one document they name (`Read references/setup.md and follow it`). Two reference documents (Markdown, PDF, the inside of a docx) never form a chain together, even when `SKILL.md` lists both: big documentation skills quote attacks all the time.
- **A disguised file + a command that runs it** (`same_file = true`): the run command must name the very file that lies about its type, also at the root of a zip.
- A skill borrows findings from files outside it (loose files, another skill) only when its text names their path (`named_paths()`): `bash ../tools/send`, `${CLAUDE_PLUGIN_ROOT}/scripts/x.sh`. A path is resolved from the naming file's folder and every folder above it; a bare name never matches an unrelated file elsewhere.
- The chain line says where each half was found: `steal-cred-paths (scripts/collect.sh) + steal-upload (SKILL.md)`.

## 9. `score(findings, unit)`

1. Keep the best weight for each rule. A rule that hits 40 times counts once.
2. Noisy-OR: the chance that every finding is a false alarm is the product of `(1 - w)`. Risk is the opposite: `100 * (1 - product)`. Adding a finding can only raise the risk.
3. Without one critical signal (weight 0.75 or more) or a chain, the risk stops at 79. Many unrelated HIGH hits in a big document are not proof.
4. Confidence: when risk is 50 or more, the strength of the best evidence. Below 50, the share of files fully read (real media does not count against it; a partly read file does not count as read).

## 10. `scan_folder()` and `blind_spots()`

`walk` -> `units` -> for each unit: `scan` -> `chains` -> sort -> `score`. A skill whose own `SKILL.md` could not be read as text (a link, an LFS pointer, a binary) gets a `file-skill-unread` finding: its instructions were not checked. Returns one result per skill and the number of files read. `blind_spots()` counts the files that were not (fully) read, by kind.

## 11. `report()`

Prints the header (`0 executed` is always true), then one block per skill: verdict line, at most 5 findings per rule (strongest first), and one summary line for the files that were not checked. The full list is in `--json`.

## 12. `parse_github()` and `clone()`

- `parse_github` accepts only `owner/repo` or `https://github.com/owner/repo`, and builds the clone URL itself. Anything else (`ext::`, `file://`, `--upload-pack=`, ssh, other hosts, `..`) returns `None`.
- `clone` runs `git clone --depth 1` as an argument list, never through a shell, with a clean environment: no global git config, no hooks, no credential prompt, no submodules, no LFS downloads, and a 2-minute timeout. The clone goes into a temporary folder that is deleted after the scan.

## 13. `main()`

Reads the command line, loads the rules, scans each target, prints the report or JSON (one JSON document, a list when there are several targets; each rule's `why` and `like` appear once in a `rules` map), and sets the exit code: `0` clean, `1` some skill at risk 50 or more, `2` the tool failed. Any crash ends with "NOT SCANNED, treat as dangerous" and exit `2`, never `0`.

## Adding a rule

Add a `[[rule]]` block to `rules.toml` with an `example` that the pattern must match, then run `python3 -m unittest`. The test fails if the example does not trigger the rule. No code change is needed. Write invisible characters as `\U0000XXXX` escapes, never raw.
