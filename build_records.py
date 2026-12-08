#!/usr/bin/env python3
"""Parse corpus/issues/*.md into records/<id>.json with id, testcase_path, php_version.

Each corpus entry is a GitHub-style markdown bug report. This extracts:

  - id:                 the numeric issue id (from the filename)
  - testcase_path:      path to the primary extracted .php script
  - testcase_candidates: when a report lists several *independent* PoC scripts
                        (alternatives / reporter variations), every one of
                        them, in document order, for the reproducer to try in
                        turn. Present only when there is more than one.
  - aux_files:          companion files the script needs at run time (data
                        files like `external.xml`, include fragments like
                        `prepare.inc`), written next to the script.
  - php_version:        first PHP version string found in the "### PHP Version"
                        section, or in "## Affected versions" as a fallback, or
                        None if nothing recognisable is present

A report often shows several ```php``` blocks. These are almost never fragments
meant to be joined into one file -- each begins with its own `<?php`, so simply
concatenating them produces `<?php ... <?php ...`, which is a parse error. They
are instead *alternative* reproducers (a minimal PoC plus a weaponised one, or
the same bug reported by several people). We therefore keep each standalone
script as its own candidate rather than concatenating, and let the reproducer
run each until one triggers.

Blocks that carry a filename label with a non-PHP extension (``` `external.xml`
```, "Create `included.xml`:", a `### `req2.php`` heading) are companion files,
written alongside the script under the record's testcase directory with their
real names so relative `include`/`fopen` paths resolve. A leading
`// name.ext: <contents>` comment inside a script is also lifted out to a
companion file (a convention used by some fuzzer reports).

Records with a single script and no companions keep the flat
`records/testcases/<id>.php` layout; anything richer gets its own
`records/testcases/<id>/` directory so companion filenames cannot collide
across records.
"""
from __future__ import annotations

import argparse
import json
import re
import shlex
from pathlib import Path

PHREEBIRD_ROOT = Path(__file__).resolve().parent
CORPUS_DIR = PHREEBIRD_ROOT / "corpus" / "issues"
RECORDS_DIR = PHREEBIRD_ROOT / "records"

# A fenced block with its info string (language tag) and body captured.
FENCE_RE = re.compile(r"^```([^\n`]*)\n(.*?)^```\s*$", re.MULTILINE | re.DOTALL)

# Extensions we treat as companion *data* files rather than runnable scripts.
COMPANION_EXTS = (
    "xml", "xsl", "xslt", "inc", "json", "txt", "html", "htm", "svg",
    "csv", "ini", "conf", "phpt", "dtd", "yaml", "yml",
)
# A backticked filename, e.g. `external.xml`, `prepare.inc`, `req2.php`.
LABEL_RE = re.compile(r"`([A-Za-z0-9_./\-]+\.[A-Za-z0-9]+)`")
# A leading `// name.ext: <contents>` comment carrying an inline companion file.
INLINE_FILE_RE = re.compile(
    r"^//\s*([A-Za-z0-9_.\-]+\.(?:%s)):\s*(\S.*)$" % "|".join(COMPANION_EXTS)
)

PHP_VERSION_RE = re.compile(
    r"\bPHP[\s:\-]*([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[-.][A-Za-z0-9]+)?)",
)
# Fallback: a bare "8.4.1" / "8.4+" / "8.4" when no "PHP X.Y" prefix is present.
BARE_VERSION_RE = re.compile(r"\b([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:\+)?\b")
CREATED_RE = re.compile(r"^- Created:\s*(\S+)", re.MULTILINE)
# A "run" command line in the issue body, typically shown as:
#   USE_ZEND_ALLOC=0 ./php -d "opcache.jit=1254" script.php
# We require at least one flag so bare "php foo.php" doesn't match. Both short
# (-d) and long (--repeat) flags count.
RUN_LINE_HINT_RE = re.compile(r"\bphp\s+--?[a-zA-Z]")
ENV_TOKEN_RE = re.compile(r"^[A-Z_][A-Z0-9_]*=")
# Options that take a following value (and that we carry over to our run).
VALUE_OPTS = {"-d", "-r", "-c", "--repeat", "--define"}
# `-f <file>` just selects the script to run; our extracted testcase replaces
# it, so encountering it ends flag collection (the script path follows).
SCRIPT_SELECTOR_OPTS = {"-f"}


def _strip_php_blocks(text: str) -> str:
    """Blank out PHP code blocks so run-command scanning only sees shell/plain
    text (where the run line lives), not the PoC source."""
    def _scrub(m: re.Match) -> str:
        lang = m.group(1).strip().lower()
        body = m.group(2)
        if lang == "php":
            return ""
        if lang in ("", "sh", "bash", "shell", "console", "text"):
            first = body.lstrip("\n").split("\n", 1)[0].strip()
            if first.startswith("<?php"):
                return ""
        return m.group(0)
    return FENCE_RE.sub(_scrub, text)


def _join_continuations(text: str) -> list[str]:
    """Collapse backslash-continued shell lines into single logical lines, so a
    multi-line `php \\\n -d ... \\\n script.php` invocation is seen whole."""
    logical: list[str] = []
    buf = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        stripped = line.lstrip("$>").strip() if not buf else line.strip()
        if buf:
            buf += " " + line.strip()
        else:
            buf = stripped
        if buf.endswith("\\"):
            buf = buf[:-1].rstrip()
            continue
        logical.append(buf)
        buf = ""
    if buf:
        logical.append(buf)
    return logical


def extract_run_command(text: str) -> tuple[dict[str, str], list[str]]:
    """Scan the issue body (outside PHP blocks) for a line like
    'USE_ZEND_ALLOC=0 php -d "opcache.jit=1254" script.php' and return
    (env dict, cli args list). Handles backslash line-continuations, leading
    env-only lines, and both short (-d) and long (--repeat) options. Returns
    ({}, []) if nothing is found.

    Only env assignments and flag args before the first positional (the script
    path) are kept; we substitute our own testcase file at run time.
    """
    scrubbed = _strip_php_blocks(text)
    for line in _join_continuations(scrubbed):
        if "php" not in line or not RUN_LINE_HINT_RE.search(line):
            continue
        try:
            tokens = shlex.split(line, posix=True)
        except ValueError:
            continue
        env: dict[str, str] = {}
        i = 0
        while i < len(tokens) and ENV_TOKEN_RE.match(tokens[i]):
            k, v = tokens[i].split("=", 1)
            env[k] = v
            i += 1
        # The next token must be the php binary itself.
        if i >= len(tokens) or not (
            tokens[i] == "php" or tokens[i] == "./php" or tokens[i].endswith("/php")
        ):
            continue
        i += 1
        cli_args: list[str] = []
        while i < len(tokens):
            t = tokens[i]
            if t in SCRIPT_SELECTOR_OPTS:
                break  # `-f script`: the script follows; our testcase replaces it.
            if t in VALUE_OPTS and i + 1 < len(tokens):
                cli_args.extend([t, tokens[i + 1]])
                i += 2
                continue
            if t.startswith("-"):
                cli_args.append(t)
                i += 1
                continue
            break  # positional (the script path); our testcase replaces it.
        if env or cli_args:
            return env, cli_args
    return {}, []


def _label_before(text: str, start: int) -> str | None:
    """The filename label attached to the block that begins at `start`, if any:
    the last backticked `name.ext` in the markdown immediately preceding the
    block (a `### `req2.php`` heading or a "Create `included.xml`:" line)."""
    head = text[:start].rstrip()
    # Look only at the couple of lines right before the fence.
    tail = "\n".join(head.splitlines()[-3:])
    labels = LABEL_RE.findall(tail)
    return labels[-1] if labels else None


def extract_blocks(text: str) -> tuple[list[tuple[str | None, str]], dict[str, str]]:
    """Return (scripts, companions).

    scripts:    list of (label, code) for each independent PHP script block, in
                document order. Each is a standalone candidate reproducer.
    companions: {filename: contents} for data/include files the scripts need.
    """
    scripts: list[tuple[str | None, str]] = []
    companions: dict[str, str] = {}

    for m in FENCE_RE.finditer(text):
        lang = m.group(1).strip().lower()
        body = m.group(2)
        label = _label_before(text, m.start())
        first = body.lstrip("\n").split("\n", 1)[0].strip()
        is_php = lang == "php" or (lang in ("", "text") and first.startswith("<?php"))

        if label and label.rsplit(".", 1)[-1].lower() in COMPANION_EXTS:
            companions[Path(label).name] = body.strip("\n") + "\n"
            continue
        if is_php:
            code = body.lstrip("\n").rstrip() + "\n"
            # Lift any leading `// name.ext: <contents>` inline companion files.
            kept: list[str] = []
            for ln in code.splitlines():
                im = INLINE_FILE_RE.match(ln.strip())
                if im:
                    companions.setdefault(Path(im.group(1)).name, im.group(2).strip() + "\n")
                kept.append(ln)
            scripts.append((label, "\n".join(kept) + "\n"))

    return scripts, companions


def extract_php_version(text: str) -> str | None:
    """Pull a PHP version from the '### PHP Version' or '## Affected versions' section."""
    for header in ("### PHP Version", "## Affected versions"):
        idx = text.find(header)
        if idx == -1:
            continue
        rest = text[idx + len(header):]
        next_section = re.search(r"\n(?:##|###)\s", rest)
        section = rest[: next_section.start()] if next_section else rest
        m = PHP_VERSION_RE.search(section)
        if m:
            return normalise_version(m.group(1))
        m = BARE_VERSION_RE.search(section)
        if m:
            return normalise_version(m.group(1))
    body_start = text.find("## Body")
    if body_start != -1:
        m = PHP_VERSION_RE.search(text[body_start:])
        if m:
            return normalise_version(m.group(1))
    return None


def normalise_version(v: str) -> str:
    return v.strip().rstrip(".,;:")


def write_testcases(
    record_id: str,
    scripts: list[tuple[str | None, str]],
    companions: dict[str, str],
    testcases_dir: Path,
    root: Path,
) -> tuple[str | None, list[str], list[str]]:
    """Materialise the script(s) and companion files on disk.

    Returns (primary_rel, candidates_rel, aux_rel): the primary script path, the
    ordered candidate paths (relative to `root`), and the companion file paths.
    """
    if not scripts:
        return None, [], []

    flat = len(scripts) == 1 and not companions
    testcases_dir.mkdir(parents=True, exist_ok=True)

    # Clear this record's prior artifacts so a change in layout (flat <-> dir)
    # or in the number of candidate blocks never leaves stale files behind.
    stale_flat = testcases_dir / f"{record_id}.php"
    if stale_flat.exists():
        stale_flat.unlink()
    stale_dir = testcases_dir / record_id
    if stale_dir.is_dir():
        import shutil
        shutil.rmtree(stale_dir)

    if flat:
        label, code = scripts[0]
        out = testcases_dir / f"{record_id}.php"
        header = f"// source: corpus/issues/{record_id}.md"
        if label:
            header += f" ({label})"
        out.write_text(header + "\n" + code)
        rel = out.resolve().relative_to(root).as_posix()
        return rel, [rel], []

    # Per-record directory: candidates + companions keep real filenames.
    rec_dir = testcases_dir / record_id
    rec_dir.mkdir(parents=True, exist_ok=True)

    aux_rel: list[str] = []
    for name, contents in companions.items():
        p = rec_dir / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(contents)
        aux_rel.append(p.resolve().relative_to(root).as_posix())

    candidates_rel: list[str] = []
    for i, (label, code) in enumerate(scripts):
        name = f"{record_id}.php" if i == 0 else f"{record_id}.alt{i}.php"
        out = rec_dir / name
        header = f"// source: corpus/issues/{record_id}.md"
        if label:
            header += f" ({label})"
        if len(scripts) > 1:
            header += f" [candidate {i + 1}/{len(scripts)}]"
        out.write_text(header + "\n" + code)
        candidates_rel.append(out.resolve().relative_to(root).as_posix())

    return candidates_rel[0], candidates_rel, aux_rel


def extract_created(text: str) -> str | None:
    m = CREATED_RE.search(text)
    return m.group(1) if m else None


def parse_corpus_entry(md_path: Path, testcases_dir: Path, root: Path) -> dict:
    text = md_path.read_text()
    record_id = md_path.stem
    scripts, companions = extract_blocks(text)
    primary, candidates, aux = write_testcases(
        record_id, scripts, companions, testcases_dir, root
    )
    env_vars, cli_args = extract_run_command(text)
    record = {
        "id": record_id,
        "testcase_path": primary,
        "php_version": extract_php_version(text),
        "created": extract_created(text),
        "env_vars": env_vars,
        "cli_args": cli_args,
        # These are set to None/[] when inapplicable so a merge clears any stale
        # value a previous (richer) extraction may have written.
        "testcase_candidates": candidates if len(candidates) > 1 else None,
        "aux_files": sorted(aux) if aux else None,
    }
    return record


# Keys this extractor owns; everything else in an existing record (reproduction,
# reclamation, uaf_spec, oracle output, required_build, ...) is preserved on
# re-generation. required_build is a manually curated field recording a specific
# commit/build a record needs when its report gives no usable version (e.g.
# "nightly"/"master") or needs a build newer than any numbered release; it is
# NOT derivable from the corpus, so the extractor never writes or clears it.
GENERATED_KEYS = frozenset(
    {"id", "testcase_path", "php_version", "created", "env_vars", "cli_args",
     "testcase_candidates", "aux_files"}
)


# Generated fields that are optional: a None value means "not applicable" and
# the key is dropped. All other generated keys are always written (php_version
# stays present as null when a report omits its version).
OPTIONAL_KEYS = frozenset({"testcase_candidates", "aux_files"})


def merge_record(existing: dict, generated: dict) -> dict:
    """Overlay the freshly generated fields onto an existing record, preserving
    every key the extractor does not own."""
    merged = dict(existing)
    for k in GENERATED_KEYS:
        v = generated.get(k)
        if v is None and k in OPTIONAL_KEYS:
            merged.pop(k, None)
        else:
            merged[k] = v
    return merged


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus", type=Path, default=CORPUS_DIR)
    ap.add_argument("--records", type=Path, default=RECORDS_DIR)
    args = ap.parse_args()

    records_dir: Path = args.records
    testcases_dir = records_dir / "testcases"
    records_dir.mkdir(parents=True, exist_ok=True)
    testcases_dir.mkdir(parents=True, exist_ok=True)

    md_files = sorted(p for p in args.corpus.glob("*.md") if p.stem.isdigit())
    corpus_ids = {p.stem for p in md_files}

    written = 0
    skipped: list[str] = []
    for md in md_files:
        record = parse_corpus_entry(md, testcases_dir, PHREEBIRD_ROOT)
        if not record["testcase_path"]:
            skipped.append(record["id"])
            continue
        # Merge onto any existing record so re-extracting testcases keeps
        # downstream data (reproduction, reclamation, uaf_spec, ...) intact.
        out_path = records_dir / f"{record['id']}.json"
        if out_path.exists():
            try:
                existing = json.loads(out_path.read_text())
            except json.JSONDecodeError:
                existing = {}
            record = merge_record(existing, record)
        else:
            record = merge_record({}, record)
        out_path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
        written += 1

    # Drop records whose corpus entry is gone, so nothing stale lingers.
    removed = 0
    for rec in records_dir.glob("*.json"):
        if rec.stem not in corpus_ids:
            rec.unlink()
            removed += 1

    print(f"wrote {written} records to {records_dir}")
    if removed:
        print(f"removed {removed} stale record(s)")
    if skipped:
        print(f"skipped {len(skipped)} entries with no PHP reproducer: {', '.join(skipped)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
