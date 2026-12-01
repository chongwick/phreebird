#!/usr/bin/env python3
"""Run a corpus entry's testcase N times against both the ASAN and release
builds of its PHP version, then record each outcome in the entry's record.

Usage:
    python3 reproducer.py <id> --runs N [--container NAME]

For the record's php_version, resolves
  <phreebird>/builds/<v>/asan/src/sapi/cli/php
  <phreebird>/builds/<v>/release/src/sapi/cli/php
and errors out if either binary is missing. Each build is invoked inside the
container that mounts phreebird at /work. The ASAN pass counts sanitizer
triggers and parses the first report; the release pass counts crashes
(process killed by signal, or output containing a known crash marker). Both
results are written back to records/<id>.json under a "reproduction" block.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

PHREEBIRD_ROOT = Path(__file__).resolve().parent
BUILDS_DIR = PHREEBIRD_ROOT / "builds"
RECORDS_DIR = PHREEBIRD_ROOT / "records"
DEFAULT_CONTAINER = "phpbuild"
CONTAINER_MOUNT = "/work"  # phreebird root inside the container

SANITIZER_MARKERS = re.compile(
    r"AddressSanitizer:|UndefinedBehaviorSanitizer:|runtime error",
)
ERROR_RE = re.compile(r"ERROR: AddressSanitizer: (\S+)")
ACCESS_RE = re.compile(r"\b(READ|WRITE) of size (\d+)")
SEGV_ACCESS_RE = re.compile(r"The signal is caused by a (\w+) memory access")
LOCATED_RE = re.compile(r"located (\d+) bytes inside of (\d+)-byte region")
FRAME_RE = re.compile(r"^\s*#\d+\s+")

# Release-build crash indicators. A PHP fatal error exits 255 and is NOT a
# crash; we only count true aborts/segfaults. docker exec propagates the
# container exit code: signal N shows up as 128+N (139 SIGSEGV, 134 SIGABRT).
CRASH_MARKERS = re.compile(
    r"Segmentation fault|Aborted|zend_mm_heap corrupted|zend_mm_panic|"
    r"double free|core dumped|SIGSEGV|SIGABRT|munmap_chunk",
)


GROUP_RE = re.compile(r"^(\d+)\.(\d+)")


def version_group(php_version: str) -> str:
    """'8.6.0' / '8.6.0-dev' / '8.6-dev' / '8.6' → '8.6'."""
    m = GROUP_RE.match(php_version)
    if not m:
        raise ValueError(f"not a major.minor version: {php_version!r}")
    return f"{m.group(1)}.{m.group(2)}"


def resolve_build(php_version: str, variant: str) -> Path:
    group = version_group(php_version)
    return BUILDS_DIR / group / variant / "src" / "sapi" / "cli" / "php"


def run_once(
    container: str,
    build_rel: str,
    testcase_rel: str,
    cli_args: list[str],
    env_vars: dict[str, str],
) -> tuple[int, str]:
    cmd = ["docker", "exec"]
    for k, v in env_vars.items():
        cmd.extend(["-e", f"{k}={v}"])
    cmd.append(container)
    cmd.append(f"{CONTAINER_MOUNT}/{build_rel}")
    cmd.extend(cli_args)
    cmd.append(f"{CONTAINER_MOUNT}/{testcase_rel}")
    proc = subprocess.run(cmd, capture_output=True, text=True)
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def is_sanitizer_hit(output: str) -> bool:
    return bool(SANITIZER_MARKERS.search(output))


def is_crash(rc: int, output: str) -> bool:
    """True when the release process died from a signal (abort/segfault)
    or its output carries a known crash marker. rc=255 is a PHP fatal and
    does NOT count.

    On Linux, a process killed by signal N exits with 128+N when the exit
    code comes through a shell (as `docker exec` does). The valid signal
    range is 1-31, so a signal termination shows up as 129-159. Negative
    rc is subprocess's native way of reporting the signal on the direct
    child."""
    if rc < 0 or 128 < rc <= 159:
        return True
    return bool(CRASH_MARKERS.search(output))


def _extract_stack(lines: list[str], start_idx: int) -> list[str]:
    frames: list[str] = []
    for line in lines[start_idx:]:
        if FRAME_RE.match(line):
            frames.append(line.strip())
        elif frames:
            break
    return frames


def parse_report(output: str) -> dict:
    """Pull bug class, access info, offset, and the three stacks out of ASAN output."""
    lines = output.splitlines()
    report: dict = {
        "bug_class": None,
        "access_type": None,
        "access_size": None,
        "offset_bytes": None,
        "region_bytes": None,
        "stacks": {"fault": [], "freed": [], "allocated": []},
    }

    error_idx = None
    for i, line in enumerate(lines):
        if report["bug_class"] is None:
            m = ERROR_RE.search(line)
            if m:
                report["bug_class"] = m.group(1).rstrip(":")
                error_idx = i
        if report["access_type"] is None:
            m = ACCESS_RE.search(line)
            if m:
                report["access_type"] = m.group(1)
                report["access_size"] = int(m.group(2))
                if not report["stacks"]["fault"]:
                    report["stacks"]["fault"] = _extract_stack(lines, i + 1)
            else:
                m = SEGV_ACCESS_RE.search(line)
                if m:
                    report["access_type"] = m.group(1)
        if report["offset_bytes"] is None:
            m = LOCATED_RE.search(line)
            if m:
                report["offset_bytes"] = int(m.group(1))
                report["region_bytes"] = int(m.group(2))
        if "freed by thread" in line and not report["stacks"]["freed"]:
            report["stacks"]["freed"] = _extract_stack(lines, i + 1)
        if "previously allocated by thread" in line and not report["stacks"]["allocated"]:
            report["stacks"]["allocated"] = _extract_stack(lines, i + 1)

    if not report["stacks"]["fault"] and error_idx is not None:
        report["stacks"]["fault"] = _extract_stack(lines, error_idx + 1)

    return report


def run_asan(
    container: str,
    build_rel: str,
    testcase_rel: str,
    n: int,
    cli_args: list[str],
    env_vars: dict[str, str],
) -> dict:
    # USE_ZEND_ALLOC=0 routes allocations through the system allocator so
    # ASAN can actually see Zend-pool UAFs; per-record env wins if it sets
    # the key explicitly.
    env = {"USE_ZEND_ALLOC": "0"}
    env.update(env_vars)
    hits = 0
    first_hit_output: str | None = None
    for i in range(n):
        rc, output = run_once(container, build_rel, testcase_rel, cli_args, env)
        if is_sanitizer_hit(output):
            hits += 1
            if first_hit_output is None:
                first_hit_output = output
            mark = "HIT"
        else:
            mark = "ok"
        print(f"  asan run {i + 1}/{n}: rc={rc} {mark}")
    return {
        "hits": hits,
        "trigger_rate": hits / n,
        "sanitizer_report": parse_report(first_hit_output) if first_hit_output else None,
        "env": env,
        "cli_args": cli_args,
    }


def run_release(
    container: str,
    build_rel: str,
    testcase_rel: str,
    cli_args: list[str],
    env_vars: dict[str, str],
) -> dict:
    rc, output = run_once(container, build_rel, testcase_rel, cli_args, env_vars)
    crashed = is_crash(rc, output)
    print(f"  release run: rc={rc} {'CRASH' if crashed else 'ok'}")
    return {
        "crashed": crashed,
        "rc": rc,
        "env": dict(env_vars),
        "cli_args": cli_args,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("id", help="corpus entry id (filename stem under records/)")
    ap.add_argument("-n", "--runs", type=int, required=True)
    ap.add_argument("--container", default=DEFAULT_CONTAINER)
    args = ap.parse_args()

    if args.runs <= 0:
        raise SystemExit("error: --runs must be positive")

    record_path = RECORDS_DIR / f"{args.id}.json"
    if not record_path.exists():
        raise SystemExit(f"error: record not found: {record_path}")
    record = json.loads(record_path.read_text())

    php_version = record.get("php_version")
    if not php_version:
        raise SystemExit(f"error: record {args.id} has no php_version")

    group = version_group(php_version)
    asan_build = resolve_build(php_version, "asan")
    release_build = resolve_build(php_version, "release")
    for variant, path in [("asan", asan_build), ("release", release_build)]:
        if not path.exists():
            raise SystemExit(
                f"error: group {group} {variant} build not found at "
                f"{path.relative_to(PHREEBIRD_ROOT)} (php_version={php_version})"
            )

    testcase_rel = record.get("testcase_path")
    if not testcase_rel:
        raise SystemExit(f"error: record {args.id} has no testcase_path")
    if not (PHREEBIRD_ROOT / testcase_rel).exists():
        raise SystemExit(f"error: testcase missing: {testcase_rel}")

    asan_rel = asan_build.relative_to(PHREEBIRD_ROOT).as_posix()
    release_rel = release_build.relative_to(PHREEBIRD_ROOT).as_posix()

    cli_args = list(record.get("cli_args") or [])
    env_vars = dict(record.get("env_vars") or {})
    if cli_args or env_vars:
        print(f"[{args.id}] record env={env_vars}  cli_args={cli_args}")

    print(f"[{args.id}] asan build: {asan_rel}")
    asan_result = run_asan(args.container, asan_rel, testcase_rel, args.runs, cli_args, env_vars)
    print(f"[{args.id}] release build: {release_rel}")
    release_result = run_release(args.container, release_rel, testcase_rel, cli_args, env_vars)

    record["reproduction"] = {
        "n_runs": args.runs,
        "asan": asan_result,
        "release": release_result,
    }
    record_path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")

    print(
        f"asan: {asan_result['hits']}/{args.runs} "
        f"({asan_result['trigger_rate']:.0%})   "
        f"release: {'CRASH' if release_result['crashed'] else 'ok'}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
