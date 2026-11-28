# How fattesh works, function by function

`fattesh.py` reads top to bottom in numbered steps. Each step is one function.

## 1. Imports and constants

Standard library only. The important constants:

- `RULES`: the path of `rules.toml`, built from the script's own folder (`__file__`). The tool never loads rules from the folder it scans, so a malicious repo cannot ship an empty rule file.
- `MAX_FILE`: at most 1 MB of a text file is read. The rest is a blind spot.
- `MEDIA`, `MEDIA_MAGIC`, `WEAK_MAGIC`: file names that promise an image, a sound, a video, a font or a PDF, and the first bytes that prove it.
- `EXECUTABLE`, `CODE_EXT`, `ARCHIVE`: the first bytes of programs (ELF, Windows, macOS, Java, WebAssembly) and archives (zip, gzip, tar, 7z...), plus extensions of compiled code and pickles.
- `TAGS`: a table that maps each Unicode tag character (U+E0020 to U+E007E) to the ASCII character it hides. U+E0041 hides "A".
- `INVISIBLE`: zero-width, bidi, soft hyphen, variation selectors, NUL and similar characters. They draw nothing on screen.
- `LOOKALIKE`: Cyrillic letters that look Latin (U+043E looks like `o`), so "ign<U+043E>re" still matches "ignore".
- `SECRET`: shapes of real API keys (`sk-ant-...`, `ghp_...`, `AKIA...`). They are redacted before printing.

All of these characters are written as escapes (`\U0000202E`) in the source. A test checks that no source file contains a raw invisible character: a security tool must not hide anything from its own reader.

## 2. `walk(root, clone)` and `sniff()`

Visits every file under the target with `os.walk`.

- A symlink is never opened. The tool reads the link text with `os.readlink` and reports it. A link that points outside the scanned folder is a strong finding, because a skill can make the model read `~/.ssh/id_rsa` as a "reference file".
- A FIFO or a device file is never opened (opening a FIFO waits forever). Every other file is opened with `O_NOFOLLOW | O_NONBLOCK`.
- `.git/` is skipped. In a local folder, `__pycache__/` is skipped too: it is your own Python's cache. In a GitHub clone it is scanned, because a shipped `.pyc` can run instead of the `.py` you read.
- **The type comes from the bytes, not the name**, because the attacker chooses the name:
  - A NUL byte in the first 8 KB means "not text". `sniff()` then looks at the first bytes: a program or a pickle is `executable`, a zip or tar is `archive`, a real image, sound, video or font is media and is **not reported**, a PDF is a `document` blind spot, anything else is `binary`.
  - A real image or sound with a zip archive at its end is a `polyglot`: viewers show the picture, but `python3 file.png` runs the Python inside. The tool checks the last 64 KB for the zip end record.
  - A file named `.png` or `.ogg` that contains text is a `mismatch`: a script dressed as media. It is reported **and** scanned as text.
  - A `.sh`, `.py` or `.md` file (or a file that starts with `#!`) that contains a NUL byte is also a `mismatch`, and is scanned anyway: one NUL byte must not hide a script.
  - UTF-16 text is decoded as text. A Git LFS pointer is a blind spot: the real file was not downloaded.
- Bytes are decoded with `errors="replace"`, so bad bytes become `?` marks instead of crashing the scan.

Returns `files` (path, text) and `skipped` (path, reason).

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
4. Confidence: when risk is 50 or more, the strength of the best evidence. Below 50, the share of files actually read (real media does not count against it).

## 10. `scan_folder()` and `blind_spots()`

`walk` -> `units` -> for each unit: `scan` -> `chains` -> sort -> `score`. Returns one result per skill and the number of files read. `blind_spots()` counts the files that were not (fully) read, by kind.

## 11. `report()`

Prints the header (`0 executed` is always true), then one block per skill: verdict line, at most 5 findings per rule (strongest first), and one summary line for the files that were not checked. The full list is in `--json`.

## 12. `parse_github()` and `clone()`

- `parse_github` accepts only `owner/repo` or `https://github.com/owner/repo`, and builds the clone URL itself. Anything else (`ext::`, `file://`, `--upload-pack=`, ssh, other hosts, `..`) returns `None`.
- `clone` runs `git clone --depth 1` as an argument list, never through a shell, with a clean environment: no global git config, no hooks, no credential prompt, no submodules, no LFS downloads, and a 2-minute timeout. The clone goes into a temporary folder that is deleted after the scan.

## 13. `main()`

Reads the command line, loads the rules, scans each target, prints the report or JSON, and sets the exit code: `0` clean, `1` some skill at risk 50 or more, `2` the tool failed. Any crash ends with "NOT SCANNED, treat as dangerous" and exit `2`, never `0`.

## Adding a rule

Add a `[[rule]]` block to `rules.toml` with an `example` that the pattern must match, then run `python3 -m unittest`. The test fails if the example does not trigger the rule. No code change is needed. Write invisible characters as `\U0000XXXX` escapes, never raw.
