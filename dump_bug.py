#!/usr/bin/env python3
import json
import subprocess
import sys
from pathlib import Path

def dump_src(site: str, context: int = 20):
    if ":" not in site:
        return
    file_rel, line_str = site.rsplit(":", 1)
    line = int(line_str)
    start = max(1, line - context)
    end = line + context
    cmd = [
        "docker", "exec", "phpbuild",
        "sed", "-n", f"{start},{end}p",
        f"/work/builds/8.6/release/src/{file_rel}"
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    print(f"=== SOURCE {site} (lines {start}-{end}) ===")
    for idx, text in enumerate(res.stdout.splitlines(), start=start):
        marker = ">>" if idx == line else "  "
        print(f"{marker} {idx:5d}: {text}")

def main():
    if len(sys.argv) != 2:
        sys.exit("Usage: python3 dump_bug.py <bugid>")
    bug_id = sys.argv[1]

    for label, path in [
        ("RECORD", Path(f"records/{bug_id}.json")),
        ("SPEC", Path(f"specs/{bug_id}.json")),
        ("BASE POC", Path(f"records/testcases/{bug_id}.php")),
    ]:
        print(f"=== {label}: {path} ===")
        print(path.read_text() if path.exists() else "(missing)")

    spec_path = Path(f"specs/{bug_id}.json")
    if spec_path.exists():
        spec = json.loads(spec_path.read_text())
        dump_src(spec.get("free_site", ""))
        dump_src(spec.get("use_site", ""))

if __name__ == "__main__":
    main()
