#!/usr/bin/env python3
"""Fetch a fixed list of php/php-src issues into corpus/issues/.

Output format matches the existing corpus: one markdown file per issue, plus
a _manifest.json index sorted by closed_at desc.

Usage:
    python3 pull_corpus.py [--token $GITHUB_TOKEN] [--corpus DIR]

Authentication is optional; without a token GitHub allows 60 core/hr, which
is enough for the fixed list. Set GITHUB_TOKEN or pass --token for higher
limits.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

PHREEBIRD_ROOT = Path(__file__).resolve().parent
CORPUS_DIR = PHREEBIRD_ROOT / "corpus" / "issues"

REPO = "php/php-src"

ISSUE_NUMBERS = [
    20352, 20518, 20856, 20872, 20877, 21419, 21499, 22060, 22062, 22063,
    22122, 22480, 22678, 22844, 23259, 23262, 23264, 23418, 23729, 23730,
    23732, 25925, 20678, 21221, 21244, 21395, 21496, 21831, 22447, 22554,
    22621, 22624, 22759, 23331,
]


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


def fetch_issue(number: int, token: str | None) -> dict:
    url = f"https://api.github.com/repos/{REPO}/issues/{number}"
    data, _ = api_get(url, token)
    if not isinstance(data, dict):
        raise SystemExit(f"error: unexpected response for issue #{number}")
    return data


def render_markdown(issue: dict) -> str:
    labels = [l["name"] for l in issue.get("labels", [])]
    label_str = ", ".join(labels) if labels else "(none)"
    state = issue.get("state") or "unknown"
    state_reason = issue.get("state_reason") or state
    body = issue.get("body") or ""
    return (
        f"# #{issue['number']}: {issue['title']}\n\n"
        f"- URL: {issue['html_url']}\n"
        f"- Author: {issue['user']['login']}\n"
        f"- State: {state} ({state_reason})\n"
        f"- Created: {issue['created_at']}\n"
        f"- Closed: {issue.get('closed_at')}\n"
        f"- Labels: {label_str}\n"
        f"- Comments on GitHub: {issue.get('comments', 0)}\n"
        "\n---\n\n## Body\n\n"
        + body
        + "\n"
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--token", default=os.environ.get("GITHUB_TOKEN"))
    ap.add_argument("--corpus", type=Path, default=CORPUS_DIR)
    args = ap.parse_args()

    issues: list[dict] = []
    for number in ISSUE_NUMBERS:
        issue = fetch_issue(number, args.token)
        if "pull_request" in issue:
            print(f"warning: #{number} is a pull request, skipping", file=sys.stderr)
            continue
        issues.append(issue)
        time.sleep(0.5)  # polite spacing

    # Sort by closed_at desc (fall back to created_at for still-open issues).
    issues.sort(
        key=lambda i: i.get("closed_at") or i.get("created_at") or "",
        reverse=True,
    )

    # Wipe and rewrite corpus/issues.
    if args.corpus.exists():
        shutil.rmtree(args.corpus)
    args.corpus.mkdir(parents=True)

    manifest = []
    for issue in issues:
        md_path = args.corpus / f"{issue['number']}.md"
        md_path.write_text(render_markdown(issue))
        manifest.append({
            "number": issue["number"],
            "title": issue["title"],
            "path": str(md_path),
            "closed_at": issue.get("closed_at"),
            "labels": sorted(l["name"] for l in issue.get("labels", [])),
            "comments": issue.get("comments", 0),
        })
    (args.corpus / "_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")

    print(f"wrote {len(issues)} issues to {args.corpus}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
