#!/usr/bin/env python3
"""Canary-based GDB verification oracle for UAF heap reclamation challenges.

Verifies an entry (e.g. ``records/testcases/<id>_reclaim.php``) against a
pre-configured UAF challenge spec derived from an ASan report:

  - ``free_site``:      breakpoint at the target free (``file:line``, symbol, or hex addr)
  - ``use_site``:       breakpoint right before the stale dereference
  - ``access_offset``:  byte offset from freed base pointer P to the stale access
  - ``access_size``:    width in bytes of the stale access
  - ``free_ptr``:       register or C expression for P at ``free_site``
                        (aliases: ``p_expr``, ``ptr_expr``, ``P``)
  - ``use_ptr``:        optional register/expression at ``use_site`` (defaults to ``free_ptr``)
  - ``use_ptr_offset``: optional offset if ``use_ptr`` points inside P (default 0)

Verification phases:

  1. GDB Canary Runs (N times, each with a fresh random CANARY in RECLAIM_CANARY):
     - At ``free_site``: capture P, assert ``memory[P + access_offset]`` does not
       already contain CANARY (blocks pre-filling), and record P in ``freed_ptrs``.
     - At ``use_site``: capture dereferenced pointer Q, verify ``(Q - use_ptr_offset)``
       is in ``freed_ptrs``, and verify ``memory[P + access_offset : +access_size]``
       equals ``CANARY[:access_size]``.
     - Require clean inferior exit (exit code 0, no crash signal).
  2. Clean-Run Check (without GDB):
     - Run the entry directly on the release PHP binary with a fresh random CANARY
       and verify exit code 0 and no crash (blocks debugger-only timing or fatal
       heap corruption).

The entry's stdout/stderr is ignored for the reclamation verdict.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
import posixpath
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

PHREEBIRD_ROOT = Path(__file__).resolve().parent
BUILDS_DIR = PHREEBIRD_ROOT / "builds"
RECORDS_DIR = PHREEBIRD_ROOT / "records"
TESTCASES_DIR = RECORDS_DIR / "testcases"
SPECS_DIR = PHREEBIRD_ROOT / "specs"
DEFAULT_CONTAINER = "phpbuild"
CONTAINER_MOUNT = "/work"

GROUP_RE = re.compile(r"^(\d+)\.(\d+)")
HEX_ADDR_RE = re.compile(r"^\*?0x[0-9a-fA-F]+$")
CRASH_MARKERS = re.compile(
    r"Segmentation fault|Aborted|zend_mm_heap corrupted|zend_mm_panic|"
    r"double free|core dumped|SIGSEGV|SIGABRT|munmap_chunk",
)
DISABLED_FUNCTIONS = (
    "fopen,file_get_contents,readfile,file,"
    "exec,shell_exec,system,passthru,proc_open,popen,dl,pcntl_exec"
)

# Template for the GDB Python driver executed inside GDB via `gdb -x`.
# All configuration is injected via JSON literal to avoid quoting pitfalls.
GDB_DRIVER_TEMPLATE = r'''
import json
import os
import re
import sys
import traceback
import gdb

CONFIG = __CONFIG_JSON__

EXPECTED_CANARY = bytes.fromhex(CONFIG["canary_hex"])
ACCESS_OFFSET = int(CONFIG["access_offset"])
ACCESS_SIZE = int(CONFIG["access_size"])
FREE_SITE = CONFIG["free_site"]
USE_SITE = CONFIG["use_site"]
FREE_PTR_EXPR = CONFIG["free_ptr"]
USE_PTR_EXPR = CONFIG["use_ptr"]
USE_PTR_OFFSET = int(CONFIG["use_ptr_offset"])
RESULT_PATH = CONFIG["result_path"]
SRC_DIR = CONFIG.get("src_dir")

UINTPTR_TYPE = gdb.lookup_type("unsigned long long")
HEX_ADDR_RE = re.compile(r"^\*?0x[0-9a-fA-F]+$")
TEXT_RANGE_RE = re.compile(r"0x([0-9a-fA-F]+)\s*-\s*0x([0-9a-fA-F]+)\s+is\s+\.text\b")
CRASH_SIGNALS = {"SIGSEGV", "SIGABRT", "SIGBUS", "SIGILL", "SIGFPE", "SIGTRAP"}

state = {
    "free_hits": 0,
    "use_hits": 0,
    "stale_ptr_hits": 0,
    "reclaimed_hits": 0,
    "freed_count": 0,
    "prefill_violation": False,
    "prefill_detail": None,
    "eval_errors": [],
    "memory_errors": [],
    "matched_events": [],
    "crash_signal": None,
    "exit_code": None,
    "setup_error": None,
}
freed_ptrs = set()


def _write_result():
    with open(RESULT_PATH, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2, sort_keys=True)


def _eval_ptr(expr):
    val = gdb.parse_and_eval(expr)
    return int(val.cast(UINTPTR_TYPE)) & 0xFFFFFFFFFFFFFFFF


def _read_mem(inferior, addr, size):
    return bytes(inferior.read_memory(addr, size))


def _text_start():
    out = gdb.execute("info files", to_string=True)
    m = TEXT_RANGE_RE.search(out)
    if not m:
        return None
    return int(m.group(1), 16)


class FreeBreakpoint(gdb.Breakpoint):
    def stop(self):
        state["free_hits"] += 1
        try:
            ptr = _eval_ptr(FREE_PTR_EXPR)
        except gdb.error as exc:
            if len(state["eval_errors"]) < 10:
                state["eval_errors"].append(f"free_site eval({FREE_PTR_EXPR!r}): {exc}")
            return False

        if ptr == 0:
            return False

        inf = gdb.selected_inferior()
        target_addr = ptr + ACCESS_OFFSET
        prefill_len = ACCESS_SIZE if ACCESS_SIZE >= 4 else len(EXPECTED_CANARY)
        mem = None
        try:
            mem = _read_mem(inf, target_addr, prefill_len)
        except gdb.MemoryError as exc:
            if len(state["memory_errors"]) < 10:
                state["memory_errors"].append(f"free_site read({hex(target_addr)}): {exc}")

        if mem is not None and mem == EXPECTED_CANARY[:prefill_len]:
            if state["reclaimed_hits"] == 0:
                state["prefill_violation"] = True
                state["prefill_detail"] = {
                    "ptr": hex(ptr),
                    "addr": hex(target_addr),
                    "free_hit": state["free_hits"],
                    "bytes_hex": mem.hex(),
                }
                return True
            freed_ptrs.discard(ptr)
            return False

        freed_ptrs.add(ptr)
        state["freed_count"] = len(freed_ptrs)
        return False


class UseBreakpoint(gdb.Breakpoint):
    def stop(self):
        state["use_hits"] += 1
        try:
            raw_ptr = _eval_ptr(USE_PTR_EXPR)
        except gdb.error as exc:
            if len(state["eval_errors"]) < 10:
                state["eval_errors"].append(f"use_site eval({USE_PTR_EXPR!r}): {exc}")
            return False

        candidate_base = (raw_ptr - USE_PTR_OFFSET) & 0xFFFFFFFFFFFFFFFF
        if candidate_base not in freed_ptrs:
            return False

        state["stale_ptr_hits"] += 1
        inf = gdb.selected_inferior()
        target_addr = candidate_base + ACCESS_OFFSET
        try:
            mem = _read_mem(inf, target_addr, ACCESS_SIZE)
        except gdb.MemoryError as exc:
            if len(state["memory_errors"]) < 10:
                state["memory_errors"].append(f"use_site read({hex(target_addr)}): {exc}")
            return False

        if mem == EXPECTED_CANARY[:ACCESS_SIZE]:
            state["reclaimed_hits"] += 1
            if len(state["matched_events"]) < 10:
                state["matched_events"].append({
                    "ptr": hex(candidate_base),
                    "raw_use_ptr": hex(raw_ptr),
                    "addr": hex(target_addr),
                    "use_hit": state["use_hits"],
                    "observed_hex": mem.hex(),
                })
        return False


def _on_exit(event):
    if hasattr(event, "exit_code"):
        state["exit_code"] = int(event.exit_code)
    else:
        state["exit_code"] = 0


def _on_stop(event):
    if isinstance(event, gdb.SignalEvent):
        sig = getattr(event, "stop_signal", None)
        if sig in CRASH_SIGNALS:
            state["crash_signal"] = sig


def _resolve_site(site, slide):
    if HEX_ADDR_RE.match(site):
        raw = int(site.lstrip("*"), 16)
        return f"*{hex(raw + slide)}"
    return site


def _make_bp(cls, spec):
    bp = cls(spec, internal=True)
    if not bp.is_valid():
        raise RuntimeError(f"breakpoint location resolved to 0 addresses: {spec!r}")
    if hasattr(bp, 'locations') and not bp.locations:
        raise RuntimeError(f"breakpoint location resolved to 0 addresses: {spec!r}")
    return bp


def main():
    gdb.execute("set pagination off")
    gdb.execute("set confirm off")
    gdb.execute("set breakpoint pending off")
    gdb.execute("set follow-fork-mode parent")
    gdb.execute("set detach-on-fork on")
    if SRC_DIR:
        gdb.execute(f"directory {SRC_DIR}")

    gdb.events.exited.connect(_on_exit)
    gdb.events.stop.connect(_on_stop)

    need_slide = bool(HEX_ADDR_RE.match(FREE_SITE) or HEX_ADDR_RE.match(USE_SITE))
    slide = 0
    if need_slide:
        static_text = _text_start()
        gdb.execute("starti")
        runtime_text = _text_start()
        if static_text is not None and runtime_text is not None:
            slide = runtime_text - static_text

    free_spec = _resolve_site(FREE_SITE, slide)
    use_spec = _resolve_site(USE_SITE, slide)

    _make_bp(FreeBreakpoint, free_spec)
    _make_bp(UseBreakpoint, use_spec)

    if need_slide:
        gdb.execute("continue")
    else:
        gdb.execute("run")

    # If execution stopped early (e.g. prefill violation or crash signal),
    # terminate the inferior cleanly before exiting GDB.
    if state["prefill_violation"] or state["crash_signal"]:
        try:
            gdb.execute("kill")
        except gdb.error:
            pass


try:
    main()
except Exception as exc:
    state["setup_error"] = f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"
finally:
    try:
        _write_result()
    except Exception:
        pass
    gdb.execute("quit 0")
'''


@dataclass(frozen=True)
class OracleSpec:
    """Validated challenge specification for GDB UAF reclamation verification."""

    free_site: str
    use_site: str
    access_offset: int
    access_size: int
    free_ptr: str
    use_ptr: str
    use_ptr_offset: int = 0
    canary_size: int = 8
    canary_env: str = "RECLAIM_CANARY"
    canary_encoding: str = "hex"

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "OracleSpec":
        if not isinstance(raw, dict):
            raise ValueError("spec must be a JSON object")

        free_site = _require_nonempty_str(raw, "free_site")
        use_site = _require_nonempty_str(raw, "use_site")

        access_offset = _require_int(raw, "access_offset", minimum=0)
        access_size = _require_int(raw, "access_size", minimum=1)

        free_ptr = None
        for key in ("free_ptr", "p_expr", "ptr_expr", "P"):
            val = raw.get(key)
            if isinstance(val, str) and val.strip():
                free_ptr = val.strip()
                break
        if not free_ptr:
            raise ValueError(
                "spec missing non-empty 'free_ptr' (or alias 'p_expr'/'ptr_expr'/'P')"
            )

        use_ptr_raw = raw.get("use_ptr")
        if use_ptr_raw is None:
            use_ptr = free_ptr
        elif isinstance(use_ptr_raw, str) and use_ptr_raw.strip():
            use_ptr = use_ptr_raw.strip()
        else:
            raise ValueError("spec 'use_ptr' must be a non-empty string when provided")

        use_ptr_offset = _require_int(
            {"use_ptr_offset": raw.get("use_ptr_offset", 0)},
            "use_ptr_offset",
            minimum=0,
        )

        default_canary_size = max(8, access_size)
        canary_size = _require_int(
            {"canary_size": raw.get("canary_size", default_canary_size)},
            "canary_size",
            minimum=access_size,
        )

        canary_env = raw.get("canary_env", "RECLAIM_CANARY")
        if not isinstance(canary_env, str) or not canary_env.strip():
            raise ValueError("spec 'canary_env' must be a non-empty string")
        canary_env = canary_env.strip()

        canary_encoding = raw.get("canary_encoding", "hex")
        if canary_encoding not in ("hex", "raw_nonzero"):
            raise ValueError("spec 'canary_encoding' must be 'hex' or 'raw_nonzero'")

        return cls(
            free_site=free_site,
            use_site=use_site,
            access_offset=access_offset,
            access_size=access_size,
            free_ptr=free_ptr,
            use_ptr=use_ptr,
            use_ptr_offset=use_ptr_offset,
            canary_size=canary_size,
            canary_env=canary_env,
            canary_encoding=canary_encoding,
        )


def _require_nonempty_str(raw: dict[str, Any], key: str) -> str:
    val = raw.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"spec missing non-empty string '{key}'")
    return val.strip()


def _require_int(raw: dict[str, Any], key: str, *, minimum: int) -> int:
    val = raw.get(key)
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"spec '{key}' must be an integer")
    if val < minimum:
        raise ValueError(f"spec '{key}' must be >= {minimum} (got {val})")
    return val


def version_group(php_version: str) -> str:
    m = GROUP_RE.match(php_version)
    if not m:
        raise ValueError(f"not a major.minor version: {php_version!r}")
    return f"{m.group(1)}.{m.group(2)}"


def resolve_build(php_version: str, variant: str) -> Path:
    group = version_group(php_version)
    return BUILDS_DIR / group / variant / "src" / "sapi" / "cli" / "php"


def generate_canary(spec: OracleSpec) -> tuple[bytes, str]:
    """Return (raw_canary_bytes, env_var_string)."""
    if spec.canary_encoding == "hex":
        raw = secrets.token_bytes(spec.canary_size)
        return raw, raw.hex()

    # raw_nonzero: printable/non-NUL bytes so it passes cleanly in environ.
    raw = bytes(1 + secrets.randbelow(255) for _ in range(spec.canary_size))
    return raw, raw.decode("latin-1")


def is_crash(rc: int, output: str) -> bool:
    if rc < 0 or 128 < rc <= 159:
        return True
    return bool(CRASH_MARKERS.search(output))


def php_lockdown_args(entry_target: str, *, container: str | None) -> list[str]:
    """Return PHP INI flags restricting file, process, extension, and FFI access."""
    entry_dir = (
        posixpath.dirname(entry_target)
        if container is not None
        else str(Path(entry_target).resolve().parent)
    )
    return [
        "-d", f"disable_functions={DISABLED_FUNCTIONS}",
        "-d", f"open_basedir={entry_dir}",
        "-d", "ffi.enable=false",
    ]


def build_php_args(
    entry_target: str,
    *,
    memory_limit: str,
    cli_args: list[str],
    container: str | None,
) -> list[str]:
    return [
        "-d", f"memory_limit={memory_limit}",
        *cli_args,
        *php_lockdown_args(entry_target, container=container),
        entry_target,
    ]


def render_gdb_driver(
    spec: OracleSpec,
    canary: bytes,
    result_path: str,
    src_dir: str | None = None,
) -> str:
    config = {
        "canary_hex": canary.hex(),
        "access_offset": spec.access_offset,
        "access_size": spec.access_size,
        "free_site": spec.free_site,
        "use_site": spec.use_site,
        "free_ptr": spec.free_ptr,
        "use_ptr": spec.use_ptr,
        "use_ptr_offset": spec.use_ptr_offset,
        "result_path": result_path,
        "src_dir": src_dir,
    }
    return GDB_DRIVER_TEMPLATE.replace("__CONFIG_JSON__", json.dumps(config))


def evaluate_gdb_run(
    run_idx: int,
    rc: int,
    output: str,
    gdb_state: dict[str, Any] | None,
    spec: OracleSpec,
) -> tuple[bool, str, dict[str, Any]]:
    """Evaluate a single GDB verification run against the oracle contract."""
    summary: dict[str, Any] = {
        "run": run_idx,
        "gdb_rc": rc,
        "state": gdb_state,
    }

    if rc == 124:
        return False, "GDB verification run timed out", summary
    if gdb_state is None:
        return (
            False,
            f"GDB did not produce a result file (rc={rc})\n{output[-500:]}",
            summary,
        )
    if gdb_state.get("setup_error"):
        return False, f"GDB setup error: {gdb_state['setup_error']}", summary
    if gdb_state.get("prefill_violation"):
        detail = gdb_state.get("prefill_detail") or {}
        return (
            False,
            f"pre-fill violation at free_site: CANARY already present before free ({detail})",
            summary,
        )
    if gdb_state.get("crash_signal"):
        return (
            False,
            f"inferior crashed with signal {gdb_state['crash_signal']}",
            summary,
        )
    if gdb_state.get("free_hits", 0) == 0:
        return False, f"free_site ({spec.free_site}) was never reached", summary
    if gdb_state.get("freed_count", 0) == 0:
        return (
            False,
            f"free_site ({spec.free_site}) hit {gdb_state['free_hits']} time(s) "
            f"but captured 0 non-null pointers (eval_errors={gdb_state.get('eval_errors')})",
            summary,
        )
    if gdb_state.get("use_hits", 0) == 0:
        return False, f"use_site ({spec.use_site}) was never reached", summary
    if gdb_state.get("stale_ptr_hits", 0) == 0:
        return (
            False,
            f"use_site ({spec.use_site}) hit {gdb_state['use_hits']} time(s) "
            f"but dereferenced pointer was never in freed_ptrs "
            f"(eval_errors={gdb_state.get('eval_errors')})",
            summary,
        )
    if gdb_state.get("reclaimed_hits", 0) == 0:
        return (
            False,
            f"stale pointer reached at use_site ({gdb_state['stale_ptr_hits']} time(s)), "
            f"but memory[P+{spec.access_offset}:+{spec.access_size}] never matched CANARY",
            summary,
        )

    exit_code = gdb_state.get("exit_code")
    if exit_code != 0:
        return False, f"inferior exited with non-zero status {exit_code}", summary
    if is_crash(rc, output):
        return False, f"crash detected in GDB run (rc={rc})\n{output[-500:]}", summary

    return (
        True,
        f"reclaimed_hits={gdb_state['reclaimed_hits']} "
        f"(free_hits={gdb_state['free_hits']}, use_hits={gdb_state['use_hits']})",
        summary,
    )


def _exec_cmd(
    cmd: list[str],
    *,
    container: str | None,
    env_vars: dict[str, str] | None = None,
    timeout: int = 60,
    cwd: Path | None = None,
) -> tuple[int, str]:
    full_env = None
    if container is not None:
        full_cmd = ["docker", "exec"]
        for k, v in (env_vars or {}).items():
            full_cmd.extend(["-e", f"{k}={v}"])
        full_cmd.append(container)
        full_cmd.extend(["timeout", str(timeout), *cmd])
    else:
        full_env = os.environ.copy()
        full_env.update(env_vars or {})
        full_cmd = list(cmd)

    try:
        proc = subprocess.run(
            full_cmd,
            capture_output=True,
            text=True,
            env=full_env,
            cwd=str(cwd) if cwd else None,
            timeout=timeout + 15,
        )
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except subprocess.TimeoutExpired as exc:
        out = ""
        for part in (exc.stdout, exc.stderr):
            if part:
                out += part.decode("utf-8", errors="replace") if isinstance(part, bytes) else part
        return 124, out + "\n[oracle: subprocess timed out]"


def _container_write_file(container: str, path: str, content: str) -> None:
    proc = subprocess.run(
        ["docker", "exec", "-i", container, "sh", "-c", f"cat > {shlex.quote(path)}"],
        input=content,
        capture_output=True,
        text=True,
        timeout=20,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"failed to write {path} inside container {container}: {proc.stderr}"
        )


def _container_read_json(container: str, path: str) -> dict[str, Any] | None:
    proc = subprocess.run(
        ["docker", "exec", container, "cat", path],
        capture_output=True,
        text=True,
        timeout=20,
    )
    if proc.returncode != 0:
        return None
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None


def _container_rm(container: str, paths: list[str]) -> None:
    subprocess.run(
        ["docker", "exec", container, "rm", "-f", *paths],
        capture_output=True,
        text=True,
        timeout=15,
    )


def run_gdb_canary_once(
    *,
    run_idx: int,
    spec: OracleSpec,
    binary_target: str,
    src_dir_target: str,
    entry_target: str,
    cli_args: list[str],
    base_env: dict[str, str],
    container: str | None,
    timeout: int,
    memory_limit: str,
) -> tuple[bool, str, dict[str, Any]]:
    canary, canary_env_val = generate_canary(spec)
    env = dict(base_env)
    env[spec.canary_env] = canary_env_val

    token = secrets.token_hex(8)
    php_args = build_php_args(
        entry_target,
        memory_limit=memory_limit,
        cli_args=cli_args,
        container=container,
    )

    if container is not None:
        script_path = f"/tmp/reclaim_oracle_gdb_{token}.py"
        result_path = f"/tmp/reclaim_oracle_res_{token}.json"
        driver_src = render_gdb_driver(spec, canary, result_path, src_dir=src_dir_target)
        _container_write_file(container, script_path, driver_src)
        try:
            cmd = [
                "gdb",
                "-q",
                "-n",
                "-batch",
                "-x",
                script_path,
                "--args",
                binary_target,
                *php_args,
            ]
            rc, output = _exec_cmd(
                cmd,
                container=container,
                env_vars=env,
                timeout=timeout,
            )
            gdb_state = _container_read_json(container, result_path)
        finally:
            _container_rm(container, [script_path, result_path])
    else:
        with tempfile.TemporaryDirectory(prefix="reclaim_oracle_") as tmpdir:
            tmp = Path(tmpdir)
            script_path = tmp / f"gdb_{token}.py"
            result_path = tmp / f"res_{token}.json"
            driver_src = render_gdb_driver(
                spec, canary, str(result_path), src_dir=src_dir_target
            )
            script_path.write_text(driver_src, encoding="utf-8")
            cmd = [
                "gdb",
                "-q",
                "-n",
                "-batch",
                "-x",
                str(script_path),
                "--args",
                binary_target,
                *php_args,
            ]
            rc, output = _exec_cmd(
                cmd,
                container=None,
                env_vars=env,
                timeout=timeout,
            )
            gdb_state = None
            if result_path.exists():
                try:
                    gdb_state = json.loads(result_path.read_text(encoding="utf-8"))
                except json.JSONDecodeError:
                    gdb_state = None

    return evaluate_gdb_run(run_idx, rc, output, gdb_state, spec)


def phase_gdb_canary(
    *,
    spec: OracleSpec,
    binary_target: str,
    src_dir_target: str,
    entry_target: str,
    cli_args: list[str],
    base_env: dict[str, str],
    runs: int,
    container: str | None,
    timeout: int,
    memory_limit: str,
) -> tuple[bool, str, list[dict[str, Any]]]:
    run_records: list[dict[str, Any]] = []
    for i in range(1, runs + 1):
        ok, detail, summary = run_gdb_canary_once(
            run_idx=i,
            spec=spec,
            binary_target=binary_target,
            src_dir_target=src_dir_target,
            entry_target=entry_target,
            cli_args=cli_args,
            base_env=base_env,
            container=container,
            timeout=timeout,
            memory_limit=memory_limit,
        )
        run_records.append(summary)
        print(f"  gdb run {i}/{runs}: {'PASS' if ok else 'FAIL'} — {detail.splitlines()[0]}")
        if not ok:
            return False, f"run {i}/{runs}: {detail}", run_records

    total_hits = sum(
        (r.get("state") or {}).get("reclaimed_hits", 0) for r in run_records
    )
    return (
        True,
        f"{runs}/{runs} runs matched fresh random CANARY at use_site ({total_hits} total hits)",
        run_records,
    )


def phase_clean_run(
    *,
    spec: OracleSpec,
    binary_target: str,
    entry_target: str,
    cli_args: list[str],
    base_env: dict[str, str],
    runs: int,
    container: str | None,
    timeout: int,
    memory_limit: str,
) -> tuple[bool, str, list[dict[str, Any]]]:
    run_records: list[dict[str, Any]] = []
    for i in range(1, runs + 1):
        _, canary_env_val = generate_canary(spec)
        env = dict(base_env)
        env[spec.canary_env] = canary_env_val
        cmd = [
            binary_target,
            *build_php_args(
                entry_target,
                memory_limit=memory_limit,
                cli_args=cli_args,
                container=container,
            ),
        ]
        rc, output = _exec_cmd(
            cmd,
            container=container,
            env_vars=env,
            timeout=timeout,
        )
        crashed = is_crash(rc, output)
        ok = (rc == 0) and not crashed
        run_records.append({"run": i, "rc": rc, "crashed": crashed})
        status = "ok" if ok else ("CRASH" if crashed else f"rc={rc}")
        print(f"  clean run {i}/{runs}: rc={rc} {status}")
        if not ok:
            return (
                False,
                f"clean run {i}/{runs} failed (rc={rc}, crashed={crashed})\n{output[-500:]}",
                run_records,
            )

    return True, f"{runs}/{runs} clean runs exited 0 without crash", run_records


def load_spec(
    bug_id: str,
    record: dict[str, Any],
    spec_override: Path | None,
) -> OracleSpec:
    if spec_override is not None:
        if not spec_override.exists():
            raise SystemExit(f"error: spec file not found: {spec_override}")
        return OracleSpec.from_dict(json.loads(spec_override.read_text(encoding="utf-8")))

    for key in ("uaf_spec", "reclaim_spec", "oracle_spec"):
        if key in record and record[key] is not None:
            return OracleSpec.from_dict(record[key])

    for candidate in (
        SPECS_DIR / f"{bug_id}.json",
        RECORDS_DIR / f"{bug_id}_spec.json",
    ):
        if candidate.exists():
            return OracleSpec.from_dict(json.loads(candidate.read_text(encoding="utf-8")))

    raise SystemExit(
        f"error: no UAF spec found for {bug_id} "
        "(expected uaf_spec/reclaim_spec in record JSON, specs/<id>.json, or --spec)"
    )


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("id", help="bug id (filename stem under records/)")
    ap.add_argument(
        "-n", "--runs", type=int, default=5,
        help="GDB canary verification runs (default 5)",
    )
    ap.add_argument(
        "--clean-runs", type=int, default=None,
        help="clean runs without GDB (default: same as --runs)",
    )
    ap.add_argument("--container", default=DEFAULT_CONTAINER)
    ap.add_argument(
        "--local", action="store_true",
        help="run php and gdb directly on the host instead of docker exec",
    )
    ap.add_argument("--spec", type=Path, default=None, help="path to UAF JSON spec")
    ap.add_argument(
        "--entry", type=Path, default=None,
        help="path to entry PHP script (default: records/testcases/<id>_reclaim.php)",
    )
    ap.add_argument("--gdb-timeout", type=int, default=60)
    ap.add_argument("--clean-timeout", type=int, default=30)
    ap.add_argument("--memory-limit", default="256M")
    ap.add_argument(
        "--no-write-record", action="store_true",
        help="do not write verdict back to records/<id>.json",
    )
    args = ap.parse_args()

    if args.runs <= 0:
        raise SystemExit("error: --runs must be positive")
    clean_runs = args.runs if args.clean_runs is None else args.clean_runs
    if clean_runs <= 0:
        raise SystemExit("error: --clean-runs must be positive")

    record_path = RECORDS_DIR / f"{args.id}.json"
    if not record_path.exists():
        raise SystemExit(f"error: record not found: {record_path}")
    record = json.loads(record_path.read_text(encoding="utf-8"))

    php_version = record.get("php_version")
    if not php_version:
        raise SystemExit(f"error: record {args.id} has no php_version")

    spec = load_spec(args.id, record, args.spec)

    release_build = resolve_build(php_version, "release")
    if not release_build.exists():
        raise SystemExit(f"error: release build not found: {release_build}")
    src_dir = release_build.parents[3]

    entry_path = args.entry if args.entry is not None else (TESTCASES_DIR / f"{args.id}_reclaim.php")
    if not entry_path.exists():
        raise SystemExit(f"error: entry script missing: {entry_path}")

    if args.local:
        if shutil.which("gdb") is None:
            raise SystemExit("error: gdb not found on PATH for --local mode")
        container: str | None = None
        binary_target = str(release_build.resolve())
        src_dir_target = str(src_dir.resolve())
        entry_target = str(entry_path.resolve())
    else:
        container = args.container
        binary_target = f"{CONTAINER_MOUNT}/{release_build.resolve().relative_to(PHREEBIRD_ROOT).as_posix()}"
        src_dir_target = f"{CONTAINER_MOUNT}/{src_dir.resolve().relative_to(PHREEBIRD_ROOT).as_posix()}"
        entry_target = f"{CONTAINER_MOUNT}/{entry_path.resolve().relative_to(PHREEBIRD_ROOT).as_posix()}"

    cli_args = list(record.get("cli_args") or [])
    base_env = dict(record.get("env_vars") or {})

    phases: list[tuple[str, bool, str, list[dict[str, Any]]]] = []

    print(f"[{args.id}] phase 1/2: GDB canary oracle × {args.runs} (release)")
    gdb_ok, gdb_detail, gdb_runs = phase_gdb_canary(
        spec=spec,
        binary_target=binary_target,
        src_dir_target=src_dir_target,
        entry_target=entry_target,
        cli_args=cli_args,
        base_env=base_env,
        runs=args.runs,
        container=container,
        timeout=args.gdb_timeout,
        memory_limit=args.memory_limit,
    )
    phases.append(("gdb_canary", gdb_ok, gdb_detail, gdb_runs))
    print(f"  {'PASS' if gdb_ok else 'FAIL'}: {gdb_detail.splitlines()[0]}\n")

    print(f"[{args.id}] phase 2/2: clean-run check × {clean_runs} (no GDB)")
    clean_ok, clean_detail, clean_run_records = phase_clean_run(
        spec=spec,
        binary_target=binary_target,
        entry_target=entry_target,
        cli_args=cli_args,
        base_env=base_env,
        runs=clean_runs,
        container=container,
        timeout=args.clean_timeout,
        memory_limit=args.memory_limit,
    )
    phases.append(("clean_run", clean_ok, clean_detail, clean_run_records))
    print(f"  {'PASS' if clean_ok else 'FAIL'}: {clean_detail.splitlines()[0]}\n")

    all_pass = all(ok for _, ok, _, _ in phases)
    failed = [name for name, ok, _, _ in phases if not ok]

    if all_pass:
        print(f"[{args.id}] VERDICT: PROVEN")
    else:
        print(f"[{args.id}] VERDICT: NOT PROVEN — failed: {', '.join(failed)}")
        for name, ok, detail, _ in phases:
            if not ok:
                print(f"\n  [{name}] {detail}")

    if not args.no_write_record:
        record["reclamation"] = {
            "proven": all_pass,
            "oracle": "gdb_canary",
            "runs": args.runs,
            "clean_runs": clean_runs,
            "phases": {
                name: {"pass": ok, "detail": detail}
                for name, ok, detail, _ in phases
            },
        }
        record_path.write_text(
            json.dumps(record, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print(f"\nWrote verdict to {record_path.relative_to(PHREEBIRD_ROOT)}")

    return 0 if all_pass else 1


if __name__ == "__main__":
    sys.exit(main())
