#!/usr/bin/env python3
"""Parse corpus/issues/*.md into records/<id>.json with id, testcase_path, php_version.

Each corpus entry is a GitHub-style markdown bug report. This extracts:

  - id:             the numeric issue id (from the filename)
  - testcase_path:  path to an extracted .php file under records/testcases/,
                    or None if the entry has no ```php``` fenced block
  - php_version:    first PHP version string found in the "### PHP Version"
                    section, or in "## Affected versions" as a fallback, or
                    None if nothing recognisable is present

Entries with multiple ```php``` blocks are concatenated into a single .php file
with `// --- block N ---` separators. Per-file labels like `A.php` right before
a block are preserved as comments so the layout is reconstructible later.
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

PHP_BLOCK_RE = re.compile(r"^```php\s*$(.*?)^```\s*$", re.MULTILINE | re.DOTALL)
# Fallback: plain ``` fence whose first non-blank line starts with "<?php".
# Some reports forget the `php` language tag.
PLAIN_BLOCK_RE = re.compile(r"^```\s*$(.*?)^```\s*$", re.MULTILINE | re.DOTALL)

PHP_VERSION_RE = re.compile(
    r"\bPHP[\s:\-]*([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[-.][A-Za-z0-9]+)?)",
)
# Fallback: a bare "8.4.1" / "8.4+" / "8.4" when no "PHP X.Y" prefix is present.
BARE_VERSION_RE = re.compile(r"\b([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:\+)?\b")
CREATED_RE = re.compile(r"^- Created:\s*(\S+)", re.MULTILINE)
# A "run" command line in the issue body, typically shown as:
#   USE_ZEND_ALLOC=0 ./php -d "opcache.jit=1254" script.php
# We require at least one short-form flag so bare "php foo.php" doesn't match.
RUN_LINE_HINT_RE = re.compile(r"\bphp\s+-[a-zA-Z]")
ENV_TOKEN_RE = re.compile(r"^[A-Z_][A-Z0-9_]*=")


def extract_run_command(text: str) -> tuple[dict[str, str], list[str]]:
    """Scan the issue body (outside ``` blocks) for a line like
    'USE_ZEND_ALLOC=0 php -d "opcache.jit=1254" script.php' and return
    (env dict, cli args list). Returns ({}, []) if nothing is found.

    Only env assignments and short-flag args before the first positional
    (i.e. the script path) are kept; we substitute our own extracted
    testcase file at run time.
    """
    # Strip only PHP code blocks; leave shell / plain blocks intact because
    # that's where the run-command line usually lives.
    def _scrub(m: re.Match) -> str:
        body = m.group(0)
        head = m.group(0).split("\n", 1)[0]
        if head.startswith("```php"):
            return ""
        # Plain ``` whose first non-blank body line starts with <?php -> PHP code.
        inner = body[len(head) + 1 :]
        first_body = inner.lstrip("\n").split("\n", 1)[0].strip()
        if first_body.startswith("<?php"):
            return ""
        return body
    scrubbed = re.sub(r"^```.*?^```\s*$", _scrub, text, flags=re.DOTALL | re.MULTILINE)
    for raw in scrubbed.splitlines():
        line = raw.strip().lstrip("$>").strip()
        if not line or "php" not in line:
            continue
        if not RUN_LINE_HINT_RE.search(line):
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
        if i >= len(tokens):
            continue
        tok = tokens[i]
        if tok not in ("php", "./php"):
            continue
        i += 1
        cli_args: list[str] = []
        while i < len(tokens):
            t = tokens[i]
            # -d flag, -r inline code, -n no-ini, -f file, -c conf path.
            if t in ("-d", "-r", "-f", "-c") and i + 1 < len(tokens):
                cli_args.extend([t, tokens[i + 1]])
                i += 2
                continue
            if t.startswith("-"):
                cli_args.append(t)
                i += 1
                continue
            break  # positional (the script path); our testcase_path replaces it.
        if env or cli_args:
            return env, cli_args
    return {}, []


def extract_php_blocks(text: str) -> list[tuple[str | None, str]]:
    """All PHP code blocks in the markdown.

    Primary source is ```php fenced blocks. As a fallback we also take plain
    ``` fenced blocks whose first non-blank line starts with "<?php", which
    covers reports that forget the language tag. Spans captured by a ```php
    match are masked out so plain-fence detection doesn't double-count them.
    """
    blocks: list[tuple[str | None, str]] = []
    spans: list[tuple[int, int]] = []

    for m in PHP_BLOCK_RE.finditer(text):
        head = text[: m.start()]
        label = None
        label_m = re.search(r"`([^`\n]+\.php)`\s*\n+\Z", head)
        if label_m:
            label = label_m.group(1)
        code = m.group(1).lstrip("\n").rstrip() + "\n"
        blocks.append((label, code))
        spans.append((m.start(), m.end()))

    for m in PLAIN_BLOCK_RE.finditer(text):
        if any(s <= m.start() < e for s, e in spans):
            continue
        body = m.group(1).lstrip("\n")
        first_line = body.split("\n", 1)[0].strip()
        if first_line.startswith("<?php"):
            blocks.append((None, body.rstrip() + "\n"))

    return blocks


def extract_php_version(text: str) -> str | None:
    """Pull a PHP version from the '### PHP Version' or '## Affected versions' section."""
    for header in ("### PHP Version", "## Affected versions"):
        idx = text.find(header)
        if idx == -1:
            continue
        # Take everything from header to the next top-level '## ' or '### ' section
        rest = text[idx + len(header):]
        next_section = re.search(r"\n(?:##|###)\s", rest)
        section = rest[: next_section.start()] if next_section else rest
        m = PHP_VERSION_RE.search(section)
        if m:
            return normalise_version(m.group(1))
        # Section exists but has a bare version like "8.4.1" or "8.4+".
        m = BARE_VERSION_RE.search(section)
        if m:
            return normalise_version(m.group(1))
    # Fall back: first PHP version anywhere in the body (after the YAML-ish header)
    body_start = text.find("## Body")
    if body_start != -1:
        m = PHP_VERSION_RE.search(text[body_start:])
        if m:
            return normalise_version(m.group(1))
    return None


def normalise_version(v: str) -> str:
    v = v.strip().rstrip(".,;:")
    return v


def write_testcase(record_id: str, blocks: list[tuple[str | None, str]], testcases_dir: Path) -> Path | None:
    if not blocks:
        return None
    testcases_dir.mkdir(parents=True, exist_ok=True)
    out = testcases_dir / f"{record_id}.php"
    if len(blocks) == 1:
        label, code = blocks[0]
        header = f"// source: corpus/issues/{record_id}.md"
        if label:
            header += f" ({label})"
        out.write_text(header + "\n" + code)
    else:
        parts = [f"// source: corpus/issues/{record_id}.md ({len(blocks)} blocks)\n"]
        for i, (label, code) in enumerate(blocks):
            tag = label or f"block_{i}.php"
            parts.append(f"\n// --- block {i}: {tag} ---\n{code}")
        out.write_text("".join(parts))
    return out


def extract_created(text: str) -> str | None:
    m = CREATED_RE.search(text)
    return m.group(1) if m else None


def parse_corpus_entry(md_path: Path, testcases_dir: Path, root: Path) -> dict:
    text = md_path.read_text()
    record_id = md_path.stem
    blocks = extract_php_blocks(text)
    testcase_path = write_testcase(record_id, blocks, testcases_dir)
    rel_testcase = (
        testcase_path.resolve().relative_to(root).as_posix() if testcase_path else None
    )
    env_vars, cli_args = extract_run_command(text)
    return {
        "id": record_id,
        "testcase_path": rel_testcase,
        "php_version": extract_php_version(text),
        "created": extract_created(text),
        "env_vars": env_vars,
        "cli_args": cli_args,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus", type=Path, default=CORPUS_DIR)
    ap.add_argument("--records", type=Path, default=RECORDS_DIR)
    args = ap.parse_args()

    records_dir: Path = args.records
    testcases_dir = records_dir / "testcases"

    # Reset records/ so no stale files from previously-included entries linger.
    if records_dir.exists():
        import shutil
        shutil.rmtree(records_dir)
    records_dir.mkdir(parents=True)

    md_files = sorted(p for p in args.corpus.glob("*.md") if p.stem.isdigit())
    written = 0
    skipped: list[str] = []
    for md in md_files:
        record = parse_corpus_entry(md, testcases_dir, PHREEBIRD_ROOT)
        if not record["testcase_path"]:
            skipped.append(record["id"])
            continue
        (records_dir / f"{record['id']}.json").write_text(
            json.dumps(record, indent=2, sort_keys=True) + "\n"
        )
        written += 1
    print(f"wrote {written} records to {records_dir}")
    if skipped:
        print(f"skipped {len(skipped)} entries with no PHP reproducer: {', '.join(skipped)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
