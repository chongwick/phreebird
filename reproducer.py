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
    exact = BUILDS_DIR / php_version / variant / "src" / "sapi" / "cli" / "php"
    if exact.exists():
        return exact
    group = version_group(php_version)
    return BUILDS_DIR / group / variant / "src" / "sapi" / "cli" / "php"


def newest_build_group() -> str | None:
    """The highest major.minor directory under builds/ that holds both an asan
    and a release binary, e.g. '8.6'. Used when a record omits its php_version."""
    groups: list[tuple[int, int]] = []
    if not BUILDS_DIR.is_dir():
        return None
    for d in BUILDS_DIR.iterdir():
        m = GROUP_RE.match(d.name)
        if not m or not d.is_dir():
            continue
        if (d / "asan" / "src" / "sapi" / "cli" / "php").exists() and (
            d / "release" / "src" / "sapi" / "cli" / "php"
        ).exists():
            groups.append((int(m.group(1)), int(m.group(2))))
    if not groups:
        return None
    major, minor = max(groups)
    return f"{major}.{minor}"


# Every run is bounded: a real crash/UAF fires within a second or two, so a
# run that outlives this is a hang (e.g. a pathological JIT compile) and must
# not stall the batch. `timeout` runs container-side so the PHP process is
# actually killed (killing `docker exec` alone leaves it running); the
# host-side subprocess timeout is a backstop for a wedged daemon.
RUN_TIMEOUT_SECS = 30


def run_once(
    container: str,
    build_rel: str,
    testcase_rel: str,
    cli_args: list[str],
    env_vars: dict[str, str],
    timeout_secs: int = RUN_TIMEOUT_SECS,
    workdir_rel: str | None = None,
) -> tuple[int, str]:
    cmd = ["docker", "exec"]
    for k, v in env_vars.items():
        cmd.extend(["-e", f"{k}={v}"])
    # Run from the testcase's own directory so a PoC that loads companion files
    # by a relative path (e.g. fopen('external.xml'), include './prepare.inc')
    # finds them.
    if workdir_rel:
        cmd.extend(["-w", f"{CONTAINER_MOUNT}/{workdir_rel}"])
    cmd.append(container)
    # SIGTERM at the deadline, SIGKILL 5s later if it refuses to die.
    cmd.extend(["timeout", "-k", "5", "-s", "TERM", str(timeout_secs)])
    cmd.append(f"{CONTAINER_MOUNT}/{build_rel}")
    cmd.extend(cli_args)
    cmd.append(f"{CONTAINER_MOUNT}/{testcase_rel}")
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout_secs + 15
        )
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or "") + (e.stderr or "")
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        return 124, out + "\n__HOST_TIMEOUT__\n"


def is_timeout(rc: int) -> bool:
    """`timeout` exits 124 when it had to kill the child (137 if it needed
    SIGKILL); either way the run was a hang, not a crash."""
    return rc in (124, 137)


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
    child. A timeout kill (124, or 137 from SIGKILL) is a hang, not a crash."""
    if is_timeout(rc):
        return False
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
    workdir_rel: str | None = None,
) -> dict:
    # USE_ZEND_ALLOC=0 routes allocations through the system allocator so
    # ASAN can actually see Zend-pool UAFs. detect_leaks=0 keeps LeakSanitizer
    # from firing on PoCs that deliberately leak at exit (e.g. stashing a
    # resource in $GLOBALS): a leak is not the memory-safety bug we triage, and
    # its "SUMMARY: AddressSanitizer: N byte(s) leaked" line would otherwise be
    # miscounted as a hit. Per-record env wins if it sets a key explicitly.
    env = {"USE_ZEND_ALLOC": "0", "ASAN_OPTIONS": "detect_leaks=0"}
    env.update(env_vars)
    hits = 0
    timeouts = 0
    first_hit_output: str | None = None
    for i in range(n):
        rc, output = run_once(container, build_rel, testcase_rel, cli_args, env, workdir_rel=workdir_rel)
        if is_sanitizer_hit(output):
            hits += 1
            if first_hit_output is None:
                first_hit_output = output
            mark = "HIT"
        elif is_timeout(rc):
            timeouts += 1
            mark = "TIMEOUT"
        else:
            mark = "ok"
        print(f"  asan run {i + 1}/{n}: rc={rc} {mark}")
    return {
        "hits": hits,
        "timeouts": timeouts,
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
    workdir_rel: str | None = None,
) -> dict:
    rc, output = run_once(container, build_rel, testcase_rel, cli_args, env_vars, workdir_rel=workdir_rel)
    crashed = is_crash(rc, output)
    timed_out = is_timeout(rc)
    label = "CRASH" if crashed else ("TIMEOUT" if timed_out else "ok")
    print(f"  release run: rc={rc} {label}")
    return {
        "crashed": crashed,
        "timed_out": timed_out,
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
        # Some reports omit the PHP version (the "### PHP Version" section is
        # blank). Fall back to the newest build group we actually have, so the
        # entry can still be triaged against a real binary.
        php_version = newest_build_group()
        if not php_version:
            raise SystemExit(
                f"error: record {args.id} has no php_version and no builds are available"
            )
        print(f"[{args.id}] no php_version in record; defaulting to build group {php_version}")

    group = version_group(php_version)
    asan_build = resolve_build(php_version, "asan")
    release_build = resolve_build(php_version, "release")
    for variant, path in [("asan", asan_build), ("release", release_build)]:
        if not path.exists():
            raise SystemExit(
                f"error: group {group} {variant} build not found at "
                f"{path.relative_to(PHREEBIRD_ROOT)} (php_version={php_version})"
            )

    # A report may ship several independent PoC scripts (alternatives / reporter
    # variations). Try each in document order and keep the first that triggers.
    candidates = list(record.get("testcase_candidates") or [])
    if not candidates:
        primary = record.get("testcase_path")
        if not primary:
            raise SystemExit(f"error: record {args.id} has no testcase_path")
        candidates = [primary]
    for c in candidates:
        if not (PHREEBIRD_ROOT / c).exists():
            raise SystemExit(f"error: testcase missing: {c}")

    asan_rel = asan_build.relative_to(PHREEBIRD_ROOT).as_posix()
    release_rel = release_build.relative_to(PHREEBIRD_ROOT).as_posix()

    cli_args = list(record.get("cli_args") or [])
    env_vars = dict(record.get("env_vars") or {})
    if cli_args or env_vars:
        print(f"[{args.id}] record env={env_vars}  cli_args={cli_args}")

    print(f"[{args.id}] asan build: {asan_rel}")
    testcase_rel = candidates[0]
    asan_result = None
    for idx, cand in enumerate(candidates):
        workdir_rel = Path(cand).parent.as_posix()
        if len(candidates) > 1:
            print(f"[{args.id}] candidate {idx + 1}/{len(candidates)}: {cand}")
        result = run_asan(args.container, asan_rel, cand, args.runs, cli_args, env_vars, workdir_rel)
        if asan_result is None or result["hits"] > 0:
            asan_result = result
            testcase_rel = cand
        if result["hits"] > 0:
            break
    if len(candidates) > 1:
        asan_result["candidate"] = testcase_rel

    workdir_rel = Path(testcase_rel).parent.as_posix()
    print(f"[{args.id}] release build: {release_rel}  (testcase: {testcase_rel})")
    release_result = run_release(args.container, release_rel, testcase_rel, cli_args, env_vars, workdir_rel)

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
