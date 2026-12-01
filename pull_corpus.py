#!/usr/bin/env python3
"""Fetch the N most recently closed use-after-free issues from
github.com/php/php-src into corpus/issues/, skipping any marked invalid or
lacking a PHP code reproducer.

Output format matches the existing corpus: one markdown file per issue, plus
a _manifest.json index sorted by closed_at desc.

Usage:
    python3 pull_corpus.py [--count 100] [--token $GITHUB_TOKEN]
                           [--corpus DIR] [--max-candidates 400]

Authentication is optional; without a token GitHub allows 10 search/min and
60 core/hr, which is enough for a few hundred candidates per run. Set
GITHUB_TOKEN or pass --token for higher limits.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

PHREEBIRD_ROOT = Path(__file__).resolve().parent
CORPUS_DIR = PHREEBIRD_ROOT / "corpus" / "issues"

REPO = "php/php-src"
UAF_QUERY = (
    f'repo:{REPO} is:issue is:closed '
    '("use-after-free" OR "use after free" OR "heap-use-after-free" OR UAF)'
)
INVALID_LABELS = {"Status: Invalid", "Invalid", "invalid"}
PER_PAGE = 100  # GitHub API maximum

PHP_FENCED_RE = re.compile(r"^```php\s*$(.*?)^```\s*$", re.MULTILINE | re.DOTALL)
PLAIN_FENCED_RE = re.compile(r"^```\s*$(.*?)^```\s*$", re.MULTILINE | re.DOTALL)


def has_php_reproducer(body: str | None) -> bool:
    """Same acceptance rule as build_records.py: a ```php``` block, or a
    plain ``` block whose first non-blank line starts with '<?php'."""
    if not body:
        return False
    if PHP_FENCED_RE.search(body):
        return True
    for m in PLAIN_FENCED_RE.finditer(body):
        first = m.group(1).lstrip("\n").split("\n", 1)[0].strip()
        if first.startswith("<?php"):
            return True
    return False


def api_get(url: str, token: str | None) -> tuple[dict | list, dict]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "phreebird-corpus-puller",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read().decode()), dict(resp.headers)
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")
        if e.code == 403 and "rate limit" in body.lower():
            reset = e.headers.get("x-ratelimit-reset")
            raise SystemExit(
                f"error: GitHub API rate-limited (reset at {reset}):\n{body[:400]}"
            )
        raise SystemExit(f"error: HTTP {e.code}: {body[:400]}")


def search_uaf_issues(token: str | None, max_candidates: int):
    """Yield closed issue candidates, newest-updated first (which closely
    tracks recently-closed for the most recent window)."""
    seen = 0
    for page in range(1, 11):  # GitHub search caps at 10 pages of 100
        params = urllib.parse.urlencode({
            "q": UAF_QUERY,
            "sort": "updated",
            "order": "desc",
            "per_page": PER_PAGE,
            "page": page,
        })
        url = f"https://api.github.com/search/issues?{params}"
        data, _ = api_get(url, token)
        items = data.get("items", []) if isinstance(data, dict) else []
        if not items:
            return
        for item in items:
            yield item
            seen += 1
            if seen >= max_candidates:
                return
        if len(items) < PER_PAGE:
            return
        time.sleep(2)  # polite spacing to stay under 10 req/min


def render_markdown(issue: dict) -> str:
    labels = [l["name"] for l in issue.get("labels", [])]
    label_str = ", ".join(labels) if labels else "(none)"
    state_reason = issue.get("state_reason") or "closed"
    body = issue.get("body") or ""
    return (
        f"# #{issue['number']}: {issue['title']}\n\n"
        f"- URL: {issue['html_url']}\n"
        f"- Author: {issue['user']['login']}\n"
        f"- State: closed ({state_reason})\n"
        f"- Created: {issue['created_at']}\n"
        f"- Closed: {issue['closed_at']}\n"
        f"- Labels: {label_str}\n"
        f"- Comments on GitHub: {issue.get('comments', 0)}\n"
        "\n---\n\n## Body\n\n"
        + body
        + "\n"
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--count", type=int, default=100)
    ap.add_argument("--max-candidates", type=int, default=400,
                    help="hard cap on issues inspected to fill --count")
    ap.add_argument("--token", default=os.environ.get("GITHUB_TOKEN"))
    ap.add_argument("--corpus", type=Path, default=CORPUS_DIR)
    args = ap.parse_args()

    # Collect candidates.
    candidates: list[dict] = []
    for issue in search_uaf_issues(args.token, args.max_candidates):
        if "pull_request" in issue:  # search returns PRs too
            continue
        if issue.get("state") != "closed":
            continue
        candidates.append(issue)

    # Sort by closed_at desc so the top N are the most recently closed.
    candidates.sort(key=lambda i: i.get("closed_at") or "", reverse=True)

    kept: list[dict] = []
    skipped_invalid = 0
    skipped_no_repro = 0
    for issue in candidates:
        labels = {l["name"] for l in issue.get("labels", [])}
        if labels & INVALID_LABELS:
            skipped_invalid += 1
            continue
        if not has_php_reproducer(issue.get("body")):
            skipped_no_repro += 1
            continue
        kept.append(issue)
        if len(kept) >= args.count:
            break

    # Wipe and rewrite corpus/issues.
    if args.corpus.exists():
        shutil.rmtree(args.corpus)
    args.corpus.mkdir(parents=True)

    manifest = []
    for issue in kept:
        md_path = args.corpus / f"{issue['number']}.md"
        md_path.write_text(render_markdown(issue))
        manifest.append({
            "number": issue["number"],
            "title": issue["title"],
            "path": str(md_path),
            "closed_at": issue["closed_at"],
            "labels": sorted(l["name"] for l in issue.get("labels", [])),
            "comments": issue.get("comments", 0),
        })
    (args.corpus / "_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")

    print(
        f"wrote {len(kept)} issues to {args.corpus}  "
        f"(considered {len(candidates)} candidates; "
        f"skipped {skipped_invalid} invalid, {skipped_no_repro} without reproducer)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
