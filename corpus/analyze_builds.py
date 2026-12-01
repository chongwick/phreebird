#!/usr/bin/env python3
"""Analyze PHP build versions needed to reproduce every entry under corpus/.

For each markdown entry it extracts the PHP versions mentioned, classifies
them as concrete builds (e.g. 8.3.6) or stream wildcards (e.g. 8.3.x), then
runs a greedy minimum-set-cover to pick the fewest builds that cover every
entry. Entries with no detectable version are listed separately.
"""
import json
import os
import re
import sys
from collections import defaultdict
from glob import glob

CORPUS = os.path.dirname(os.path.abspath(__file__))
ISSUES_DIR = os.path.join(CORPUS, "issues")

# Match things like 8.3.6, 8.3.6-dev, 8.3.x, 8.3-dev, 7.4.33 — PHP major 5/7/8/9 only.
VERSION_RE = re.compile(
    r"\b(?P<maj>[5789])\.(?P<min>\d{1,2})"
    r"(?:\.(?P<patch>x|\d{1,3}))?"
    r"(?:-(?P<pre>dev|RC\d*|alpha\d*|beta\d*|snapshot))?\b",
    re.IGNORECASE,
)

PHP_VERSION_FIELD = re.compile(
    r"###\s*PHP Version\s*\n+(?P<body>.*?)(?=\n###|\Z)",
    re.DOTALL | re.IGNORECASE,
)


def extract_versions(text, title):
    """Return (concrete_builds, stream_wildcards) for one entry.

    concrete_builds: set of strings like "8.3.6", "8.3.6-dev", "master"
    stream_wildcards: set of (major, minor) tuples that accept any patch
    """
    concrete = set()
    streams = set()

    m = PHP_VERSION_FIELD.search(text)
    field = m.group("body").strip() if m else ""

    # The template field is the most reliable signal when filled in.
    primary_sources = []
    if field:
        primary_sources.append(field)
    primary_sources.append(title)
    secondary_source = text

    def scan(src, into_concrete, into_streams):
        for match in VERSION_RE.finditer(src):
            maj = match.group("maj")
            minor = match.group("min")
            patch = match.group("patch")
            pre = (match.group("pre") or "").lower()
            if patch is None:
                if pre == "dev":
                    into_concrete.add(f"{maj}.{minor}-dev")
                else:
                    into_streams.add((maj, minor))
            elif patch.lower() == "x":
                into_streams.add((maj, minor))
            else:
                token = f"{maj}.{minor}.{patch}"
                if pre:
                    token += f"-{pre}"
                into_concrete.add(token)

    for src in primary_sources:
        scan(src, concrete, streams)

    # If we still have nothing, fall back to the full body.
    if not concrete and not streams:
        scan(secondary_source, concrete, streams)

    if re.search(r"\bmaster\b|\bphp-src/master\b|-dev\b", (field + "\n" + title), re.IGNORECASE):
        if "-dev" in (field + " " + title):
            # already captured by VERSION_RE via -dev; nothing more
            pass
        if re.search(r"\bmaster\b", field + " " + title, re.IGNORECASE):
            concrete.add("master")

    return concrete, streams


def stream_of(build):
    """Return (major, minor) stream of a concrete build, or None for 'master'."""
    if build == "master":
        return None
    m = re.match(r"(\d+)\.(\d+)", build)
    return (m.group(1), m.group(2)) if m else None


def build_covers(build, entry):
    """A build covers an entry if the build is in its concrete set, or the
    build's stream matches a wildcard stream the entry accepts."""
    concrete, streams = entry
    if build in concrete:
        return True
    s = stream_of(build)
    if s is not None and s in streams:
        return True
    # A stream wildcard also accepts the concrete build for that stream.
    if s is not None:
        for c in concrete:
            if stream_of(c) == s:
                return True
    return False


def greedy_set_cover(entries_by_file, candidates):
    """entries_by_file: {path: (concrete, streams)}; candidates: iterable of build strings.

    Returns: list of (build, [paths covered]) in pick order, plus uncovered paths.
    """
    remaining = {p: v for p, v in entries_by_file.items()}
    picks = []
    pool = list(candidates)
    while remaining:
        best = None
        best_cov = set()
        for b in pool:
            cov = {p for p, v in remaining.items() if build_covers(b, v)}
            if len(cov) > len(best_cov):
                best = b
                best_cov = cov
        if best is None or not best_cov:
            break
        picks.append((best, sorted(best_cov)))
        pool = [b for b in pool if b != best]
        for p in best_cov:
            remaining.pop(p, None)
    return picks, sorted(remaining.keys())


def choose_representative(stream, concrete_pool):
    """Pick a concrete build from pool for a stream; prefers highest patch."""
    maj, minor = stream
    members = []
    for b in concrete_pool:
        if b == "master":
            continue
        m = re.match(r"(\d+)\.(\d+)\.(\d+)(?:-(.*))?", b)
        if m and m.group(1) == maj and m.group(2) == minor:
            patch = int(m.group(3))
            pre = m.group(4) or ""
            members.append((patch, pre, b))
    if not members:
        return None
    # Highest patch, prefer non-dev
    members.sort(key=lambda t: (t[0], 0 if not t[1] else -1), reverse=True)
    return members[0][2]


def main():
    files = sorted(glob(os.path.join(ISSUES_DIR, "*.md")))
    if not files:
        print(f"no markdown files in {ISSUES_DIR}", file=sys.stderr)
        sys.exit(1)

    entries = {}
    no_version = []
    for path in files:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
        title = text.split("\n", 1)[0]
        concrete, streams = extract_versions(text, title)
        if not concrete and not streams:
            no_version.append(path)
            continue
        entries[path] = (concrete, streams)

    # Build candidate pool: every concrete version mentioned anywhere.
    concrete_pool = set()
    stream_pool = set()
    for concrete, streams in entries.values():
        concrete_pool |= concrete
        stream_pool |= streams

    # Any stream that has no concrete representative in the pool needs one.
    # Add a synthetic ".x" build for such streams so cover is feasible.
    extra = set()
    for s in stream_pool:
        if choose_representative(s, concrete_pool) is None:
            extra.add(f"{s[0]}.{s[1]}.x")
    candidates = concrete_pool | extra

    picks, uncovered = greedy_set_cover(entries, candidates)

    # Per-entry breakdown
    report = {
        "total_entries": len(files),
        "entries_with_versions": len(entries),
        "entries_without_versions": len(no_version),
        "unique_concrete_versions": sorted(concrete_pool),
        "unique_stream_wildcards": sorted([f"{a}.{b}.x" for a, b in stream_pool]),
        "minimum_build_set": [
            {"build": b, "covers_count": len(ps), "covers": [os.path.basename(p) for p in ps]}
            for b, ps in picks
        ],
        "uncovered_entries": [os.path.basename(p) for p in uncovered],
        "entries_without_version_mention": [os.path.basename(p) for p in no_version],
    }

    per_entry = {}
    for p, (c, s) in sorted(entries.items()):
        per_entry[os.path.basename(p)] = {
            "concrete": sorted(c),
            "streams": sorted([f"{a}.{b}.x" for a, b in s]),
        }

    # Write JSON + a readable text summary
    json_path = os.path.join(CORPUS, "build_analysis.json")
    with open(json_path, "w") as f:
        json.dump({"summary": report, "per_entry": per_entry}, f, indent=2)

    print(f"Analyzed {len(files)} entries")
    print(f"  with detectable versions: {len(entries)}")
    print(f"  without detectable versions: {len(no_version)}")
    print(f"  unique concrete versions seen: {len(concrete_pool)}")
    print(f"  unique stream wildcards seen: {len(stream_pool)}")
    print()
    print(f"Minimum build set ({len(picks)} builds cover {len(entries) - len(uncovered)} entries):")
    for b, ps in picks:
        print(f"  {b:16s}  covers {len(ps):3d} entries")
    if uncovered:
        print(f"\nUncovered entries ({len(uncovered)}):")
        for p in uncovered:
            print(f"  {os.path.basename(p)}")
    if no_version:
        print(f"\nEntries with no version mention ({len(no_version)}):")
        for p in no_version[:20]:
            print(f"  {os.path.basename(p)}")
        if len(no_version) > 20:
            print(f"  ... and {len(no_version) - 20} more")
    print(f"\nDetailed report: {json_path}")


if __name__ == "__main__":
    main()
