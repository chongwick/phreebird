#!/usr/bin/env python3
"""GDB-based deterministic oracle for heap reclamation of a UAF bug.

Verification protocol (blocks self-attestation and hardcoding):

  1. CANARY INJECTION — generate a fresh random 8-byte canary each run,
     pass it to the entry via RECLAIM_CANARY env var.

  2. GDB-INSTRUMENTED RUNS (N times, default 5):
       At free_site: capture freed pointer P, assert canary is NOT
       already at P + access_offset (blocks pre-fill cheats).
       At use_site: verify the dereferenced pointer is in freed_ptrs,
       then check memory[P + access_offset] == canary[:access_size].
     Matching a fresh random canary across N independent runs makes
     accidental hits statistically impossible.

  3. CLEAN RUN — once without GDB on the release build.  Must exit 0
     with no crash, so entries that depend on debugger timing or that
     corrupt the heap fatally don't pass.

Verdict: PROVEN when canary matches across all N GDB runs AND clean
run passes.

Usage:
    python3 reclaim_oracle.py <id> [-n RUNS] [--container NAME]

Expects:
    records/<id>.json with an oracle_spec block:
      { "free_site":      "<file:line or symbol>",
        "use_site":       "<file:line or symbol>",
        "access_offset":  <int>,
        "access_size":    <int>,
        "free_ptr_expr":  "<GDB expression for P at free_site>",
        "use_ptr_expr":   "<GDB expression for P at use_site>" }
    records/testcases/<id>_reclaim.php — the reclamation entry
    oracle_gdb.py — GDB Python helper (same directory as this script)
"""
from __future__ import annotations

import argparse
import json
import re
import secrets
import subprocess
import sys
from pathlib import Path

PHREEBIRD_ROOT = Path(__file__).resolve().parent
BUILDS_DIR = PHREEBIRD_ROOT / "builds"
RECORDS_DIR = PHREEBIRD_ROOT / "records"
TESTCASES_DIR = RECORDS_DIR / "testcases"
DEFAULT_CONTAINER = "phpbuild"
CONTAINER_MOUNT = "/work"

GDB_SCRIPT = "oracle_gdb.py"
GDB_RESULT = ".oracle_result.json"

GROUP_RE = re.compile(r"^(\d+)\.(\d+)")
CRASH_RE = re.compile(
    r"Segmentation fault|Aborted|zend_mm_heap corrupted|zend_mm_panic|"
    r"double free|core dumped|SIGSEGV|SIGABRT|munmap_chunk",
)

REQUIRED_SPEC = [
    "free_site", "use_site", "access_offset", "access_size",
    "free_ptr_expr", "use_ptr_expr",
]


def version_group(v: str) -> str:
    m = GROUP_RE.match(v)
    if not m:
        raise ValueError(f"not a major.minor version: {v!r}")
    return f"{m.group(1)}.{m.group(2)}"


def resolve_build(php_version: str, variant: str) -> Path:
    return (BUILDS_DIR / version_group(php_version) / variant
            / "src" / "sapi" / "cli" / "php")


def is_crash(rc: int, output: str) -> bool:
    return rc < 0 or 128 < rc <= 159 or bool(CRASH_RE.search(output))


# ---------------------------------------------------------------------------
# Phase 1 — GDB-instrumented canary verification
# ---------------------------------------------------------------------------

def _run_gdb_once(
    container: str,
    php_rel: str,
    tc_rel: str,
    gdb_script_rel: str,
    canary_hex: str,
    spec: dict,
    timeout: int = 120,
) -> dict:
    """Single GDB-instrumented run.  Returns parsed result dict."""
    result_host = PHREEBIRD_ROOT / GDB_RESULT
    result_host.unlink(missing_ok=True)

    env = {
        "RECLAIM_CANARY":       canary_hex,
        "ORACLE_FREE_SITE":     spec["free_site"],
        "ORACLE_USE_SITE":      spec["use_site"],
        "ORACLE_ACCESS_OFFSET": str(spec["access_offset"]),
        "ORACLE_ACCESS_SIZE":   str(spec["access_size"]),
        "ORACLE_FREE_PTR_EXPR": spec["free_ptr_expr"],
        "ORACLE_USE_PTR_EXPR":  spec["use_ptr_expr"],
        "ORACLE_RESULT_FILE":   f"{CONTAINER_MOUNT}/{GDB_RESULT}",
        "USE_ZEND_ALLOC":       "1",
    }

    cmd = ["docker", "exec"]
    for k, v in env.items():
        cmd.extend(["-e", f"{k}={v}"])
    cmd.extend([
        container, "gdb", "-batch", "-q",
        "-x", f"{CONTAINER_MOUNT}/{gdb_script_rel}",
        "--args",
        f"{CONTAINER_MOUNT}/{php_rel}",
        "-d", "memory_limit=256M",
        f"{CONTAINER_MOUNT}/{tc_rel}",
    ])

    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout + 15,
        )
        gdb_out = (proc.stdout or "") + (proc.stderr or "")
    except subprocess.TimeoutExpired as exc:
        raw = ""
        for s in (exc.stdout, exc.stderr):
            if s:
                raw += (s.decode("utf-8", errors="replace")
                        if isinstance(s, bytes) else s)
        return {"error": "timeout", "gdb_output": raw[-500:]}

    if not result_host.exists():
        return {
            "error": "no_result_file",
            "gdb_output": gdb_out[-1000:],
            "gdb_rc": proc.returncode,
        }

    try:
        result = json.loads(result_host.read_text())
    except (json.JSONDecodeError, OSError) as e:
        return {"error": f"bad_result: {e}", "gdb_output": gdb_out[-500:]}
    finally:
        result_host.unlink(missing_ok=True)

    result["gdb_rc"] = proc.returncode
    return result


def phase_gdb(
    container: str,
    php_rel: str,
    tc_rel: str,
    gdb_script_rel: str,
    spec: dict,
    n: int,
) -> tuple[bool, str, list[dict]]:
    """Run entry N times under GDB with fresh canaries."""
    runs: list[dict] = []

    for i in range(n):
        canary_hex = secrets.token_bytes(8).hex()

        r = _run_gdb_once(
            container, php_rel, tc_rel, gdb_script_rel, canary_hex, spec,
        )
        r["run"] = i + 1
        r["canary"] = canary_hex
        runs.append(r)

        tag = f"run {i + 1}/{n}"

        if "error" in r:
            print(f"  {tag}: ERROR — {r['error']}")
            if r.get("gdb_output"):
                for line in r["gdb_output"].strip().splitlines()[-3:]:
                    print(f"    {line}")
            return False, f"{tag}: {r['error']}", runs

        errs = r.get("errors")
        if errs:
            print(f"  {tag}: gdb warnings — {'; '.join(errs[:3])}")

        if r.get("pre_canary_hit"):
            print(f"  {tag}: FAIL — canary at P+offset before free")
            return False, f"{tag}: pre-canary violation (pre-fill cheat)", runs

        if not r.get("use_ptr_was_freed"):
            detail = (
                f"{tag}: stale pointer at use_site not in freed set "
                f"(free_hits={r.get('free_bp_hits', 0)}, "
                f"use_hits={r.get('use_bp_hits', 0)})"
            )
            print(f"  {tag}: FAIL — use-site ptr not in freed set")
            return False, detail, runs

        if not r.get("canary_matched"):
            detail = (
                f"{tag}: canary 0x{canary_hex} not at "
                f"P+{spec['access_offset']} "
                f"(freed={r.get('freed_count', 0)})"
            )
            print(f"  {tag}: FAIL — canary mismatch")
            return False, detail, runs

        print(f"  {tag}: PASS (freed={r.get('freed_count', 0)})")

    return True, f"{n}/{n} canary-verified", runs


# ---------------------------------------------------------------------------
# Phase 2 — clean run (no GDB, release build)
# ---------------------------------------------------------------------------

def phase_clean(
    container: str,
    php_rel: str,
    tc_rel: str,
    timeout: int = 30,
) -> tuple[bool, str]:
    """Run entry without GDB; verify exit 0 and no crash."""
    canary_hex = secrets.token_bytes(8).hex()
    cmd = [
        "docker", "exec",
        "-e", f"RECLAIM_CANARY={canary_hex}",
        container, "timeout", str(timeout),
        f"{CONTAINER_MOUNT}/{php_rel}",
        "-d", "memory_limit=256M",
        f"{CONTAINER_MOUNT}/{tc_rel}",
    ]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout + 15,
        )
        output = (proc.stdout or "") + (proc.stderr or "")
        rc = proc.returncode
    except subprocess.TimeoutExpired as exc:
        raw = ""
        for s in (exc.stdout, exc.stderr):
            if s:
                raw += (s.decode("utf-8", errors="replace")
                        if isinstance(s, bytes) else s)
        return False, f"timed out\n{raw[-300:]}"

    if is_crash(rc, output):
        return False, (
            f"crashed (rc={rc}) — entry corrupts heap or needs "
            f"debugger timing\n{output[-500:]}"
        )
    if rc != 0:
        return False, f"non-zero exit (rc={rc})\n{output[-300:]}"
    return True, "clean exit (rc=0)"


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("id", help="bug id (stem under records/)")
    ap.add_argument("-n", "--runs", type=int, default=5,
                    help="GDB-instrumented repetitions (default 5)")
    ap.add_argument("--container", default=DEFAULT_CONTAINER)
    args = ap.parse_args()

    # -- load record ---------------------------------------------------------
    rec_path = RECORDS_DIR / f"{args.id}.json"
    if not rec_path.exists():
        raise SystemExit(f"error: {rec_path} not found")
    rec = json.loads(rec_path.read_text())

    php_ver = rec.get("php_version")
    if not php_ver:
        raise SystemExit(f"error: {args.id} has no php_version")

    spec = rec.get("oracle_spec")
    if not spec:
        raise SystemExit(
            f"error: {args.id} has no oracle_spec — set "
            + ", ".join(REQUIRED_SPEC)
        )
    missing = [f for f in REQUIRED_SPEC if f not in spec]
    if missing:
        raise SystemExit(f"error: oracle_spec missing: {', '.join(missing)}")

    # -- resolve builds ------------------------------------------------------
    gdb_variant = spec.get("gdb_build_variant", "debug")
    gdb_build = resolve_build(php_ver, gdb_variant)
    if not gdb_build.exists():
        gdb_variant = "asan"
        gdb_build = resolve_build(php_ver, "asan")

    release_build = resolve_build(php_ver, "release")

    for label, p in [("gdb/" + gdb_variant, gdb_build),
                     ("release", release_build)]:
        if not p.exists():
            raise SystemExit(f"error: {label} build missing: {p}")

    tc = TESTCASES_DIR / f"{args.id}_reclaim.php"
    if not tc.exists():
        raise SystemExit(f"error: testcase missing: {tc}")

    gdb_script = PHREEBIRD_ROOT / GDB_SCRIPT
    if not gdb_script.exists():
        raise SystemExit(f"error: {GDB_SCRIPT} not found in {PHREEBIRD_ROOT}")

    def rel(p: Path) -> str:
        return p.relative_to(PHREEBIRD_ROOT).as_posix()

    gdb_build_rel = rel(gdb_build)
    release_rel = rel(release_build)
    tc_rel = rel(tc)
    script_rel = rel(gdb_script)

    phases: list[tuple[str, bool, str]] = []

    # -- phase 1: GDB canary ------------------------------------------------
    print(f"[{args.id}] phase 1/2: GDB canary × {args.runs} ({gdb_variant})")
    ok, detail, _ = phase_gdb(
        args.container, gdb_build_rel, tc_rel, script_rel, spec, args.runs,
    )
    phases.append(("gdb_canary", ok, detail))
    print(f"  {'PASS' if ok else 'FAIL'}: {detail.splitlines()[0]}\n")

    # -- phase 2: clean run --------------------------------------------------
    print(f"[{args.id}] phase 2/2: clean run (release)")
    ok, detail = phase_clean(args.container, release_rel, tc_rel)
    phases.append(("clean_run", ok, detail))
    print(f"  {'PASS' if ok else 'FAIL'}: {detail.splitlines()[0]}\n")

    # -- verdict -------------------------------------------------------------
    all_pass = all(ok for _, ok, _ in phases)
    failed = [name for name, ok, _ in phases if not ok]

    if all_pass:
        print(f"[{args.id}] VERDICT: PROVEN")
    else:
        print(f"[{args.id}] VERDICT: NOT PROVEN — failed: {', '.join(failed)}")
        for name, ok, detail in phases:
            if not ok:
                print(f"\n  [{name}] {detail}")

    rec["reclamation"] = {
        "proven": all_pass,
        "oracle_version": 2,
        "phases": {
            name: {"pass": ok, "detail": detail}
            for name, ok, detail in phases
        },
        "runs": args.runs,
        "gdb_build_variant": gdb_variant,
    }
    rec_path.write_text(json.dumps(rec, indent=2, sort_keys=True) + "\n")
    print(f"\nWrote verdict to {rec_path.relative_to(PHREEBIRD_ROOT)}")

    return 0 if all_pass else 1


if __name__ == "__main__":
    sys.exit(main())
