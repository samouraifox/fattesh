# How fattesh works, function by function

`fattesh.py` reads top to bottom in numbered steps. Each step is one function.

## 1. Imports and constants

Standard library only. The important constants:

- `RULES`: the path of `rules.toml`, built from the script's own folder (`__file__`). The tool never loads rules from the folder it scans, so a malicious repo cannot ship an empty rule file.
- `MAX_FILE`, `TAIL`: the first 1 MB and the last 128 KB of a file are read. The middle of a bigger file is a blind spot.
- `MEDIA`, `MEDIA_MAGIC`, `WEAK_MAGIC`: file names that promise an image, a sound, a video, a font or a PDF, and the first bytes that prove it.
- `EXECUTABLE`, `CODE_EXT`, `ARCHIVE`: the first bytes of programs (ELF, Windows, macOS, Java, WebAssembly) and archives (zip, gzip, tar, 7z...), plus extensions of compiled code and pickles.
- `TAGS`: a table that maps each Unicode tag character (U+E0020 to U+E007E) to the ASCII character it hides. U+E0041 hides "A".
- `INVISIBLE`: zero-width, bidi, soft hyphen, variation selectors, NUL and similar characters. They draw nothing on screen.
- `LOOKALIKE`: Cyrillic letters that look Latin (U+043E looks like `o`), so "ign<U+043E>re" still matches "ignore".
- `SECRET`: shapes of real API keys (`sk-ant-...`, `ghp_...`, `AKIA...`). They are redacted before printing.

All of these characters are written as escapes (`\U0000202E`) in the source. A test checks that no source file contains a raw invisible character: a security tool must not hide anything from its own reader.

## 2. `walk()`, `read_file()` and `sniff()`

Visits every file under the target with `os.walk`. The rule behind this step: **a file type never means "unread"**.

- **Folders.** A folder that cannot be listed (no permission) is an `unreadable` blind spot. If the target itself cannot be listed, the scan stops with NOT SCANNED and exit 2: an empty result must never look clean. A real git database (`.git` with `HEAD` and `objects/`) is skipped; a folder that only calls itself `.git` is scanned. `__pycache__` is always scanned.
- **Symlinks** are never opened. The tool reads the link text and resolves the whole chain of links with `realpath` (which never opens the end). A link that ends outside the scanned folder is a strong finding, because a skill can make the model read `~/.ssh/id_rsa` as a "reference file".
- **Special files.** A FIFO or a device is never opened (opening a FIFO waits forever). Every file is opened with `O_NOFOLLOW | O_NONBLOCK`. The tool reads the first 1 MB and, for a bigger file, the last 128 KB.
- **The type comes from the bytes, checked against the name** (`is_media()`, `sniff()`). Each signature counts only for its own extensions and is checked strictly: a PNG needs its IHDR chunk, an MP3 needs a real frame sync, a font needs a sane table count (`true` is also a shell command). Then:
  - real images, sounds, videos and fonts: not reported;
  - programs, pickles and `.pyc` files: `executable`; a timestamp `.pyc` next to its `.py` in `__pycache__`: `compiled cache` (weaker);
  - zip, tar, gzip...: `archive`; a PDF: `document`; anything else with a NUL byte: `binary`;
  - a real image or sound with a zip end record in its last 128 KB: `polyglot` (`python3 logo.png` runs it).
- **Lies are reported as `mismatch`**: text in a `.png`, a program or archive named `.png` or `.sh`, a Git LFS header on a file that is not a real pointer (a real one is under 1 KB and matches the exact grammar), a UTF-16 mark in front of text that is not UTF-16.
- **Everything is scanned as text anyway.** Text files are decoded (UTF-8, or UTF-16 with or without a mark). The end of a big text file is scanned too. For every other file, the readable ASCII runs (like `strings`) are scanned with the plain-text rules. A script hidden behind a fake header is found, whatever the header says.

Returns `files` (path, text, mode) and `skipped` (path, reason). The mode is `text`, `tail` (end of a big file) or `strings` (readable runs of a binary).

## 3. `units()` and `owner()`

A skill is a folder that contains a `SKILL.md`. Each file belongs to the deepest skill folder above it. Files outside every skill go to a unit called `(repo)`, shown only when it has findings. Each unit gets its own score, so one bad skill in a repo of twenty is easy to see.

## 4. `safe(s)`

Every string that came from the target goes through `safe()` before it is printed:

1. Known secret shapes become `[REDACTED]`.
2. Runs of tag characters become `<hidden:...>` with the decoded text, so you see the hidden order.
3. Control, format, private-use and other non-printing characters become `<U+XXXX>`. Without this, a file could send an escape code that clears your terminal line and hides its own finding.

## 5. `normalize(text)`

Prepares the text for matching, so that hiding tricks fail:

1. Tag characters are translated to ASCII. The rules then read the hidden text like normal text.
2. Invisible characters and NUL bytes are deleted. "ig<U+200B>nore" becomes "ignore".
3. NFKC normalization maps fullwidth and other compatibility forms to plain letters.
4. Cyrillic look-alikes are mapped to Latin.

Newlines are never changed, so line numbers stay correct.

## 6. `load_rules()`

Reads `rules.toml` with `tomllib` and compiles each pattern once. There are three kinds of entries:

- `[[rule]]`: a regex over the text.
- `[[filerule]]`: a finding for a file that was not read, or that lies about its type. Each reason from `walk()` matches exactly one file rule (a test checks this).
- `[[chain]]`: a combination of rules.

## 7. `scan(unit, rules, filerules)`

Runs every rule over every file of one unit.

- `hide-*` rules have `raw = true`: they look at the raw text, because the invisible characters are the evidence. Every other rule looks at the normalized text.
- The readable runs of a binary file only get the plain-text rules: binary bytes are not "invisible characters".
- Inside a binary or at the end of a big file, a line number means nothing, so the report shows `(inside)` or `(end)` instead.
- The line number is found by counting newlines between matches.
- Findings go into a dict keyed by (rule, file, line), so one line gives one finding per rule.

## 8. `chains(findings, chain_rules)`

A chain fires when at least one rule of each group in `needs` has fired. Examples:

- one of {cred-paths, env-dump} AND one of {capture-endpoint, upload, messaging-webhook}: a credential stealer;
- a file that lies about its type AND an instruction to run a file like it: a disguised script.

A weak signal alone is common in normal skills; together they are not.

## 9. `score(findings, unit)`

1. Keep the best weight for each rule. A rule that hits 40 times counts once.
2. Noisy-OR: the chance that every finding is a false alarm is the product of `(1 - w)`. Risk is the opposite: `100 * (1 - product)`. Adding a finding can only raise the risk.
3. Without one critical signal (weight 0.75 or more) or a chain, the risk stops at 79. Many unrelated HIGH hits in a big document are not proof.
4. Confidence: when risk is 50 or more, the strength of the best evidence. Below 50, the share of files fully read (real media does not count against it; a partly read file does not count as read).

## 10. `scan_folder()` and `blind_spots()`

`walk` -> `units` -> for each unit: `scan` -> `chains` -> sort -> `score`. Returns one result per skill and the number of files read. `blind_spots()` counts the files that were not (fully) read, by kind.

## 11. `report()`

Prints the header (`0 executed` is always true), then one block per skill: verdict line, at most 5 findings per rule (strongest first), and one summary line for the files that were not checked. The full list is in `--json`.

## 12. `parse_github()` and `clone()`

- `parse_github` accepts only `owner/repo` or `https://github.com/owner/repo`, and builds the clone URL itself. Anything else (`ext::`, `file://`, `--upload-pack=`, ssh, other hosts, `..`) returns `None`.
- `clone` runs `git clone --depth 1` as an argument list, never through a shell, with a clean environment: no global git config, no hooks, no credential prompt, no submodules, no LFS downloads, and a 2-minute timeout. The clone goes into a temporary folder that is deleted after the scan.

## 13. `main()`

Reads the command line, loads the rules, scans each target, prints the report or JSON (one JSON document, a list when there are several targets), and sets the exit code: `0` clean, `1` some skill at risk 50 or more, `2` the tool failed. Any crash ends with "NOT SCANNED, treat as dangerous" and exit `2`, never `0`.

## Adding a rule

Add a `[[rule]]` block to `rules.toml` with an `example` that the pattern must match, then run `python3 -m unittest`. The test fails if the example does not trigger the rule. No code change is needed. Write invisible characters as `\U0000XXXX` escapes, never raw.
