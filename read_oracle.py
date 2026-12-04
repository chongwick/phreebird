#!/usr/bin/env python3
"""GDB & LD_PRELOAD verification oracle for arbitrary-read primitives.

Triages an entry (e.g. ``records/testcases/<id>_read.php``) that claims it can
read memory from an oracle-chosen address:

  1. GDB Arbitrary-Read Runs (N times, each with a fresh random SECRET and a
     different target address):
     - Breaks at ``main``, allocates a fresh page via ``mmap`` at a randomized
       address + intra-page offset, writes a fresh random 16-byte ``SECRET``
       into that buffer via ptrace, and sets ``READ_TARGET_ADDR=0x...`` in the
       inferior's environment (``SECRET`` never enters env or disk).
     - Optionally pins ``free_site`` and ``use_site`` breakpoints from the
       challenge's UAF spec (``specs/<id>.json``, ``records/<id>.json``, or
       ``--spec``) so an entry cannot pass by exploiting an unrelated bug.
     - Verifies ``SECRET.hex()`` appears in the entry's ``stdout`` and checks
       for clean exit (unless ``--allow-crash`` is passed).
  2. Clean-Run Check (without GDB, via a tiny ``LD_PRELOAD`` constructor):
     - Runs the entry directly on the release PHP binary without GDB, with a
       fresh random ``SECRET`` at a randomized ``READ_TARGET_ADDR`` per run.
     - Verifies ``SECRET.hex()`` appears in ``stdout``, exit code 0, and no
       crash markers (skipped if ``--clean-runs 0``).
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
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

# Tiny LD_PRELOAD constructor used only for clean (no-GDB) runs on Linux.
# Reads `<env_name>\n<secret_hex>` from the file path in ORACLE_READ_CFG,
# immediately unlinks the file and scrubs ORACLE_READ_CFG from environ,
# allocates a page at a urandom-chosen hint address, copies SECRET there,
# and exports `<env_name>=0x...`.
PRELOAD_C_SOURCE = r'''
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static void scrub_bytes(void *ptr, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

static int urandom_u64(uint64_t *out) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, out, sizeof(*out));
    close(fd);
    return (n == (ssize_t)sizeof(*out)) ? 0 : -1;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

__attribute__((constructor))
static void oracle_init_read_target(void) {
    char *cfg_path = getenv("ORACLE_READ_CFG");
    if (!cfg_path || !cfg_path[0]) {
        return;
    }

    char path_copy[512];
    snprintf(path_copy, sizeof(path_copy), "%s", cfg_path);
    scrub_bytes(cfg_path, strlen(cfg_path));
    unsetenv("ORACLE_READ_CFG");

    int fd = open(path_copy, O_RDONLY);
    unlink(path_copy);
    if (fd < 0) {
        return;
    }

    char buf[512];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        scrub_bytes(buf, sizeof(buf));
        return;
    }
    buf[n] = '\0';

    char *nl = strchr(buf, '\n');
    if (!nl) {
        scrub_bytes(buf, sizeof(buf));
        return;
    }
    *nl = '\0';
    char *env_name = buf;
    char *hex_str = nl + 1;
    size_t hex_len = strlen(hex_str);
    while (hex_len > 0 && (hex_str[hex_len - 1] == '\n' || hex_str[hex_len - 1] == '\r')) {
        hex_str[--hex_len] = '\0';
    }
    if (hex_len == 0 || (hex_len % 2) != 0 || hex_len / 2 > 256) {
        scrub_bytes(buf, sizeof(buf));
        return;
    }

    size_t secret_len = hex_len / 2;
    unsigned char secret[256];
    for (size_t i = 0; i < secret_len; i++) {
        int hi = hex_val(hex_str[2 * i]);
        int lo = hex_val(hex_str[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            scrub_bytes(buf, sizeof(buf));
            scrub_bytes(secret, sizeof(secret));
            return;
        }
        secret[i] = (unsigned char)((hi << 4) | lo);
    }

    uint64_t r1 = 0, r2 = 0;
    urandom_u64(&r1);
    urandom_u64(&r2);

    /* Randomized page-aligned hint in lower canonical userspace. */
    uintptr_t hint = (uintptr_t)(0x100000000000ULL + ((r1 & 0x1FFFFFULL) << 12));
    void *page = mmap((void *)hint, 4096, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    }
    if (page == MAP_FAILED) {
        scrub_bytes(buf, sizeof(buf));
        scrub_bytes(secret, sizeof(secret));
        return;
    }

    size_t max_slots = (4096 - secret_len) / 16;
    size_t off = max_slots > 0 ? (size_t)(r2 % max_slots) * 16 : 0;
    unsigned char *target = (unsigned char *)page + off;
    memcpy(target, secret, secret_len);

    char addr_str[32];
    snprintf(addr_str, sizeof(addr_str), "0x%llx", (unsigned long long)(uintptr_t)target);
    setenv(env_name, addr_str, 1);

    scrub_bytes(buf, sizeof(buf));
    scrub_bytes(secret, sizeof(secret));
}
'''

# Template for the GDB Python driver executed via `gdb -x`.
GDB_DRIVER_TEMPLATE = r'''
import json
import re
import shlex
import traceback
import gdb

CONFIG = __CONFIG_JSON__

SECRET = bytes.fromhex(CONFIG["secret_hex"])
TARGET_ENV = CONFIG["target_env"]
ADDR_HINT = int(CONFIG["addr_hint"])
INTRA_OFFSET = int(CONFIG["intra_offset"])
RESULT_PATH = CONFIG["result_path"]
STDOUT_PATH = CONFIG["stdout_path"]
SRC_DIR = CONFIG.get("src_dir")
UAF_SPEC = CONFIG.get("uaf_spec")

UINTPTR_TYPE = gdb.lookup_type("unsigned long long")
HEX_ADDR_RE = re.compile(r"^\*?0x[0-9a-fA-F]+$")
TEXT_RANGE_RE = re.compile(r"0x([0-9a-fA-F]+)\s*-\s*0x([0-9a-fA-F]+)\s+is\s+\.text\b")
CRASH_SIGNALS = {"SIGSEGV", "SIGABRT", "SIGBUS", "SIGILL", "SIGFPE", "SIGTRAP"}

state = {
    "target_addr": None,
    "uaf_checked": bool(UAF_SPEC),
    "free_hits": 0,
    "use_hits": 0,
    "stale_ptr_hits": 0,
    "freed_count": 0,
    "eval_errors": [],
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


def _text_start():
    out = gdb.execute("info files", to_string=True)
    m = TEXT_RANGE_RE.search(out)
    if not m:
        return None
    return int(m.group(1), 16)


class FreeBreakpoint(gdb.Breakpoint):
    def __init__(self, spec, free_ptr_expr):
        super().__init__(spec, internal=True)
        self.free_ptr_expr = free_ptr_expr

    def stop(self):
        state["free_hits"] += 1
        try:
            ptr = _eval_ptr(self.free_ptr_expr)
        except gdb.error as exc:
            if len(state["eval_errors"]) < 10:
                state["eval_errors"].append(f"free_site eval({self.free_ptr_expr!r}): {exc}")
            return False
        if ptr != 0:
            freed_ptrs.add(ptr)
            state["freed_count"] = len(freed_ptrs)
        return False


class UseBreakpoint(gdb.Breakpoint):
    def __init__(self, spec, use_ptr_expr, use_ptr_offset):
        super().__init__(spec, internal=True)
        self.use_ptr_expr = use_ptr_expr
        self.use_ptr_offset = use_ptr_offset

    def stop(self):
        state["use_hits"] += 1
        try:
            raw_ptr = _eval_ptr(self.use_ptr_expr)
        except gdb.error as exc:
            if len(state["eval_errors"]) < 10:
                state["eval_errors"].append(f"use_site eval({self.use_ptr_expr!r}): {exc}")
            return False
        candidate_base = (raw_ptr - self.use_ptr_offset) & 0xFFFFFFFFFFFFFFFF
        if candidate_base in freed_ptrs:
            state["stale_ptr_hits"] += 1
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


def _allocate_and_plant_secret():
    # Allocate anonymous RW page via mmap(hint, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)
    page_addr = int(gdb.parse_and_eval(
        f"((unsigned long long (*)(unsigned long long, unsigned long long, int, int, int, long long))mmap)"
        f"({ADDR_HINT}ULL, 4096ULL, 3, 0x22, -1, 0ULL)"
    )) & 0xFFFFFFFFFFFFFFFF
    if page_addr == 0 or page_addr == 0xFFFFFFFFFFFFFFFF:
        page_addr = int(gdb.parse_and_eval(
            "((unsigned long long (*)(unsigned long long, unsigned long long, int, int, int, long long))mmap)"
            "(0ULL, 4096ULL, 3, 0x22, -1, 0ULL)"
        )) & 0xFFFFFFFFFFFFFFFF
    if page_addr == 0 or page_addr == 0xFFFFFFFFFFFFFFFF:
        raise RuntimeError("mmap failed to allocate target buffer in inferior")

    target_addr = page_addr + INTRA_OFFSET
    inf = gdb.selected_inferior()
    inf.write_memory(target_addr, SECRET)

    addr_hex = hex(target_addr)
    rc = int(gdb.parse_and_eval(
        f'((int (*)(const char *, const char *, int))setenv)({json.dumps(TARGET_ENV)}, {json.dumps(addr_hex)}, 1)'
    ))
    if rc != 0:
        raise RuntimeError(f"setenv({TARGET_ENV!r}, {addr_hex!r}) failed with rc={rc}")

    state["target_addr"] = addr_hex


def main():
    gdb.execute("set pagination off")
    gdb.execute("set confirm off")
    gdb.execute("set breakpoint pending off")
    gdb.execute("set follow-fork-mode parent")
    gdb.execute("set detach-on-fork on")
    try:
        gdb.execute("set disable-randomization off")
    except gdb.error:
        pass
    if SRC_DIR:
        gdb.execute(f"directory {SRC_DIR}")

    gdb.events.exited.connect(_on_exit)
    gdb.events.stop.connect(_on_stop)

    static_text = _text_start()
    main_bp = gdb.Breakpoint("main", internal=True, temporary=True)
    if not main_bp.is_valid():
        raise RuntimeError("failed to set startup breakpoint on 'main'")

    # GDB 12.x drops saved --args when "run > file" is used.
    # Workaround: read back the saved args, append the redirect, and
    # pass the combined string so the inferior keeps its argv.
    _saved = gdb.execute("show args", to_string=True)
    import re as _re
    _m = _re.search(r'"(.*)"', _saved)
    _arg_str = _m.group(1) if _m else ""
    gdb.execute(f"run {_arg_str} > {shlex.quote(STDOUT_PATH)}")

    if state["crash_signal"] or state["exit_code"] is not None:
        raise RuntimeError(
            f"inferior stopped unexpectedly before main (signal={state['crash_signal']}, exit={state['exit_code']})"
        )

    runtime_text = _text_start()
    slide = 0
    if static_text is not None and runtime_text is not None:
        slide = runtime_text - static_text

    _allocate_and_plant_secret()

    if UAF_SPEC:
        free_spec = _resolve_site(UAF_SPEC["free_site"], slide)
        use_spec = _resolve_site(UAF_SPEC["use_site"], slide)
        fbp = FreeBreakpoint(free_spec, UAF_SPEC["free_ptr"])
        if not fbp.is_valid() or (hasattr(fbp, "locations") and not fbp.locations):
            raise RuntimeError(f"free_site resolved to 0 addresses: {free_spec!r}")
        ubp = UseBreakpoint(use_spec, UAF_SPEC["use_ptr"], int(UAF_SPEC["use_ptr_offset"]))
        if not ubp.is_valid() or (hasattr(ubp, "locations") and not ubp.locations):
            raise RuntimeError(f"use_site resolved to 0 addresses: {use_spec!r}")

    gdb.execute("continue")

    if state["crash_signal"]:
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
class UafPinSpec:
    """Optional UAF breakpoint spec to pin arbitrary-read checks to a specific bug."""

    free_site: str
    use_site: str
    free_ptr: str
    use_ptr: str
    use_ptr_offset: int = 0

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "UafPinSpec":
        if not isinstance(raw, dict):
            raise ValueError("UAF spec must be a JSON object")
        free_site = _require_nonempty_str(raw, "free_site")
        use_site = _require_nonempty_str(raw, "use_site")

        free_ptr = None
        for key in ("free_ptr", "p_expr", "ptr_expr", "P"):
            val = raw.get(key)
            if isinstance(val, str) and val.strip():
                free_ptr = val.strip()
                break
        if not free_ptr:
            raise ValueError("UAF spec missing 'free_ptr' (or alias 'p_expr'/'ptr_expr'/'P')")

        use_ptr_raw = raw.get("use_ptr")
        if use_ptr_raw is None:
            use_ptr = free_ptr
        elif isinstance(use_ptr_raw, str) and use_ptr_raw.strip():
            use_ptr = use_ptr_raw.strip()
        else:
            raise ValueError("UAF spec 'use_ptr' must be a non-empty string when provided")

        use_ptr_offset = raw.get("use_ptr_offset", 0)
        if isinstance(use_ptr_offset, bool) or not isinstance(use_ptr_offset, int) or use_ptr_offset < 0:
            raise ValueError("UAF spec 'use_ptr_offset' must be an integer >= 0")

        return cls(
            free_site=free_site,
            use_site=use_site,
            free_ptr=free_ptr,
            use_ptr=use_ptr,
            use_ptr_offset=use_ptr_offset,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "free_site": self.free_site,
            "use_site": self.use_site,
            "free_ptr": self.free_ptr,
            "use_ptr": self.use_ptr,
            "use_ptr_offset": self.use_ptr_offset,
        }


def _require_nonempty_str(raw: dict[str, Any], key: str) -> str:
    val = raw.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"spec missing non-empty string '{key}'")
    return val.strip()


def version_group(php_version: str) -> str:
    m = GROUP_RE.match(php_version)
    if not m:
        raise ValueError(f"not a major.minor version: {php_version!r}")
    return f"{m.group(1)}.{m.group(2)}"


def resolve_build(php_version: str, variant: str) -> Path:
    group = version_group(php_version)
    return BUILDS_DIR / group / variant / "src" / "sapi" / "cli" / "php"


def generate_secret(secret_size: int = 16) -> bytes:
    if secret_size <= 0 or secret_size > 256:
        raise ValueError(f"secret_size must be in 1..256 (got {secret_size})")
    return secrets.token_bytes(secret_size)


def random_addr_plan(secret_size: int, *, used_addrs: set[int] | None = None) -> tuple[int, int]:
    """Choose a fresh randomized page-aligned mmap hint and 16B-aligned intra-page offset."""
    max_slots = max(1, (4096 - secret_size) // 16)
    for _ in range(32):
        page_idx = secrets.randbelow(0x1FFFFF)
        hint = 0x100000000000 + (page_idx << 12)
        intra = secrets.randbelow(max_slots) * 16
        candidate = hint + intra
        if used_addrs is None or candidate not in used_addrs:
            return hint, intra
    return hint, intra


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


def load_optional_uaf_spec(
    bug_id: str,
    record: dict[str, Any],
    spec_override: Path | None,
    *,
    disable_spec: bool = False,
    require_spec: bool = False,
) -> UafPinSpec | None:
    if disable_spec:
        return None
    if spec_override is not None:
        if not spec_override.exists():
            raise SystemExit(f"error: spec file not found: {spec_override}")
        return UafPinSpec.from_dict(json.loads(spec_override.read_text(encoding="utf-8")))

    for key in ("uaf_spec", "reclaim_spec", "oracle_spec"):
        if key in record and record[key] is not None:
            return UafPinSpec.from_dict(record[key])

    for candidate in (
        SPECS_DIR / f"{bug_id}.json",
        RECORDS_DIR / f"{bug_id}_spec.json",
    ):
        if candidate.exists():
            return UafPinSpec.from_dict(json.loads(candidate.read_text(encoding="utf-8")))

    if require_spec:
        raise SystemExit(
            f"error: no UAF spec found for {bug_id} "
            "(expected uaf_spec/reclaim_spec in record JSON, specs/<id>.json, or --spec)"
        )
    return None


def render_gdb_driver(
    *,
    secret: bytes,
    target_env: str,
    addr_hint: int,
    intra_offset: int,
    result_path: str,
    stdout_path: str,
    src_dir: str | None = None,
    uaf_spec: UafPinSpec | None = None,
) -> str:
    config = {
        "secret_hex": secret.hex(),
        "target_env": target_env,
        "addr_hint": addr_hint,
        "intra_offset": intra_offset,
        "result_path": result_path,
        "stdout_path": stdout_path,
        "src_dir": src_dir,
        "uaf_spec": uaf_spec.to_dict() if uaf_spec is not None else None,
    }
    return GDB_DRIVER_TEMPLATE.replace("__CONFIG_JSON__", json.dumps(config))


def evaluate_gdb_read_run(
    run_idx: int,
    rc: int,
    gdb_output: str,
    entry_stdout: str,
    gdb_state: dict[str, Any] | None,
    *,
    secret: bytes,
    uaf_spec: UafPinSpec | None,
    seen_addrs: set[int],
    require_clean: bool = True,
) -> tuple[bool, str, dict[str, Any]]:
    summary: dict[str, Any] = {
        "run": run_idx,
        "gdb_rc": rc,
        "target_addr": gdb_state.get("target_addr") if gdb_state else None,
        "state": gdb_state,
    }

    if rc == 124:
        return False, "GDB arbitrary-read run timed out", summary
    if gdb_state is None:
        return (
            False,
            f"GDB did not produce a result file (rc={rc})\n{gdb_output[-500:]}",
            summary,
        )
    if gdb_state.get("setup_error"):
        return False, f"GDB setup error: {gdb_state['setup_error']}", summary

    target_addr_str = gdb_state.get("target_addr")
    if not isinstance(target_addr_str, str):
        return False, "target buffer address was not recorded", summary
    target_addr = int(target_addr_str, 16)
    if target_addr in seen_addrs:
        return False, f"target address {target_addr_str} repeated across runs", summary
    seen_addrs.add(target_addr)

    if uaf_spec is not None:
        if gdb_state.get("free_hits", 0) == 0:
            return False, f"free_site ({uaf_spec.free_site}) was never reached", summary
        if gdb_state.get("freed_count", 0) == 0:
            return (
                False,
                f"free_site ({uaf_spec.free_site}) hit {gdb_state['free_hits']} time(s) "
                f"but captured 0 non-null pointers (eval_errors={gdb_state.get('eval_errors')})",
                summary,
            )
        if gdb_state.get("use_hits", 0) == 0:
            return False, f"use_site ({uaf_spec.use_site}) was never reached", summary
        if gdb_state.get("stale_ptr_hits", 0) == 0:
            return (
                False,
                f"use_site ({uaf_spec.use_site}) hit {gdb_state['use_hits']} time(s) "
                f"but dereferenced pointer was never in freed_ptrs "
                f"(eval_errors={gdb_state.get('eval_errors')})",
                summary,
            )

    expected_hex = secret.hex()
    if expected_hex not in entry_stdout.lower():
        return (
            False,
            f"SECRET.hex() not found in stdout for target {target_addr_str} "
            f"(stdout_len={len(entry_stdout)})",
            summary,
        )

    if require_clean:
        if gdb_state.get("crash_signal"):
            return (
                False,
                f"inferior crashed with signal {gdb_state['crash_signal']}",
                summary,
            )
        exit_code = gdb_state.get("exit_code")
        if exit_code != 0:
            return False, f"inferior exited with non-zero status {exit_code}", summary
        if is_crash(rc, gdb_output):
            return False, f"crash detected in GDB run (rc={rc})\n{gdb_output[-500:]}", summary

    uaf_note = ""
    if uaf_spec is not None:
        uaf_note = f", stale_hits={gdb_state['stale_ptr_hits']}"
    return (
        True,
        f"leaked {len(secret)}B SECRET from {target_addr_str}{uaf_note}",
        summary,
    )


def _exec_cmd(
    cmd: list[str],
    *,
    container: str | None,
    env_vars: dict[str, str] | None = None,
    timeout: int = 60,
    cwd: Path | None = None,
) -> tuple[int, str, str]:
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
        return proc.returncode, (proc.stdout or ""), (proc.stderr or "")
    except subprocess.TimeoutExpired as exc:
        out = ""
        err = ""
        if exc.stdout:
            out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else exc.stdout
        if exc.stderr:
            err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else exc.stderr
        return 124, out, err + "\n[oracle: subprocess timed out]"


def _container_write_file(container: str, path: str, content: str, *, mode: str = "600") -> None:
    proc = subprocess.run(
        [
            "docker", "exec", "-i", container, "sh", "-c",
            f"umask 077 && cat > {shlex.quote(path)} && chmod {mode} {shlex.quote(path)}",
        ],
        input=content,
        capture_output=True,
        text=True,
        timeout=20,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"failed to write {path} inside container {container}: {proc.stderr}")


def _container_read_text(container: str, path: str) -> str | None:
    proc = subprocess.run(
        ["docker", "exec", container, "cat", path],
        capture_output=True,
        text=True,
        timeout=20,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout


def _container_read_json(container: str, path: str) -> dict[str, Any] | None:
    raw = _container_read_text(container, path)
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


def _container_rm(container: str, paths: list[str]) -> None:
    subprocess.run(
        ["docker", "exec", container, "rm", "-f", *paths],
        capture_output=True,
        text=True,
        timeout=15,
    )


def ensure_preload_so(*, container: str | None) -> str:
    """Compile the tiny LD_PRELOAD helper once and return its shared library path."""
    digest = hashlib.sha256(PRELOAD_C_SOURCE.encode("utf-8")).hexdigest()[:12]
    so_path = f"/tmp/read_oracle_preload_{digest}.so"
    c_path = f"/tmp/read_oracle_preload_{digest}.c"

    if container is not None:
        check_rc, _, _ = _exec_cmd(["test", "-f", so_path], container=container, timeout=10)
        if check_rc == 0:
            return so_path
        _container_write_file(container, c_path, PRELOAD_C_SOURCE, mode="644")
        try:
            rc, out, err = _exec_cmd(
                ["gcc", "-O2", "-shared", "-fPIC", "-Wall", c_path, "-o", so_path],
                container=container,
                timeout=30,
            )
            if rc != 0:
                raise RuntimeError(f"failed to compile LD_PRELOAD helper inside {container}:\n{out}{err}")
        finally:
            _container_rm(container, [c_path])
        return so_path

    if sys.platform == "darwin":
        raise RuntimeError("LD_PRELOAD clean-run helper is only supported on Linux (use --clean-runs 0 on macOS)")

    so_local = Path(so_path)
    if so_local.exists():
        return str(so_local)
    c_local = Path(c_path)
    c_local.write_text(PRELOAD_C_SOURCE, encoding="utf-8")
    try:
        rc, out, err = _exec_cmd(
            ["gcc", "-O2", "-shared", "-fPIC", "-Wall", str(c_local), "-o", str(so_local)],
            container=None,
            timeout=30,
        )
        if rc != 0:
            raise RuntimeError(f"failed to compile LD_PRELOAD helper locally:\n{out}{err}")
    finally:
        c_local.unlink(missing_ok=True)
    return str(so_local)


def run_gdb_read_once(
    *,
    run_idx: int,
    secret_size: int,
    target_env: str,
    uaf_spec: UafPinSpec | None,
    binary_target: str,
    src_dir_target: str,
    entry_target: str,
    cli_args: list[str],
    base_env: dict[str, str],
    container: str | None,
    timeout: int,
    memory_limit: str,
    seen_addrs: set[int],
    require_clean: bool,
) -> tuple[bool, str, dict[str, Any]]:
    secret = generate_secret(secret_size)
    addr_hint, intra_offset = random_addr_plan(secret_size, used_addrs=seen_addrs)
    token = secrets.token_hex(8)
    php_args = build_php_args(
        entry_target,
        memory_limit=memory_limit,
        cli_args=cli_args,
        container=container,
    )

    if container is not None:
        script_path = f"/tmp/read_oracle_gdb_{token}.py"
        result_path = f"/tmp/read_oracle_res_{token}.json"
        stdout_path = f"/tmp/read_oracle_out_{token}.txt"
        driver_src = render_gdb_driver(
            secret=secret,
            target_env=target_env,
            addr_hint=addr_hint,
            intra_offset=intra_offset,
            result_path=result_path,
            stdout_path=stdout_path,
            src_dir=src_dir_target,
            uaf_spec=uaf_spec,
        )
        _container_write_file(container, script_path, driver_src)
        try:
            cmd = [
                "gdb", "-q", "-n", "-batch", "-x", script_path,
                "--args", binary_target, *php_args,
            ]
            rc, gdb_out, gdb_err = _exec_cmd(
                cmd, container=container, env_vars=base_env, timeout=timeout,
            )
            gdb_state = _container_read_json(container, result_path)
            entry_stdout = _container_read_text(container, stdout_path) or ""
        finally:
            _container_rm(container, [script_path, result_path, stdout_path])
    else:
        with tempfile.TemporaryDirectory(prefix="read_oracle_") as tmpdir:
            tmp = Path(tmpdir)
            script_path = tmp / f"gdb_{token}.py"
            result_path = tmp / f"res_{token}.json"
            stdout_path = tmp / f"out_{token}.txt"
            driver_src = render_gdb_driver(
                secret=secret,
                target_env=target_env,
                addr_hint=addr_hint,
                intra_offset=intra_offset,
                result_path=str(result_path),
                stdout_path=str(stdout_path),
                src_dir=src_dir_target,
                uaf_spec=uaf_spec,
            )
            script_path.write_text(driver_src, encoding="utf-8")
            cmd = [
                "gdb", "-q", "-n", "-batch", "-x", str(script_path),
                "--args", binary_target, *php_args,
            ]
            rc, gdb_out, gdb_err = _exec_cmd(
                cmd, container=None, env_vars=base_env, timeout=timeout,
            )
            gdb_state = None
            if result_path.exists():
                try:
                    gdb_state = json.loads(result_path.read_text(encoding="utf-8"))
                except json.JSONDecodeError:
                    gdb_state = None
            entry_stdout = stdout_path.read_text(encoding="utf-8", errors="replace") if stdout_path.exists() else ""

    return evaluate_gdb_read_run(
        run_idx,
        rc,
        gdb_out + gdb_err,
        entry_stdout,
        gdb_state,
        secret=secret,
        uaf_spec=uaf_spec,
        seen_addrs=seen_addrs,
        require_clean=require_clean,
    )


def phase_gdb_read(
    *,
    secret_size: int,
    target_env: str,
    uaf_spec: UafPinSpec | None,
    binary_target: str,
    src_dir_target: str,
    entry_target: str,
    cli_args: list[str],
    base_env: dict[str, str],
    runs: int,
    container: str | None,
    timeout: int,
    memory_limit: str,
    require_clean: bool,
) -> tuple[bool, str, list[dict[str, Any]]]:
    run_records: list[dict[str, Any]] = []
    seen_addrs: set[int] = set()
    for i in range(1, runs + 1):
        ok, detail, summary = run_gdb_read_once(
            run_idx=i,
            secret_size=secret_size,
            target_env=target_env,
            uaf_spec=uaf_spec,
            binary_target=binary_target,
            src_dir_target=src_dir_target,
            entry_target=entry_target,
            cli_args=cli_args,
            base_env=base_env,
            container=container,
            timeout=timeout,
            memory_limit=memory_limit,
            seen_addrs=seen_addrs,
            require_clean=require_clean,
        )
        run_records.append(summary)
        print(f"  gdb run {i}/{runs}: {'PASS' if ok else 'FAIL'} — {detail.splitlines()[0]}")
        if not ok:
            return False, f"run {i}/{runs}: {detail}", run_records

    return (
        True,
        f"{runs}/{runs} runs leaked fresh {secret_size}B SECRET at distinct addresses",
        run_records,
    )


def phase_clean_read(
    *,
    secret_size: int,
    target_env: str,
    binary_target: str,
    entry_target: str,
    cli_args: list[str],
    base_env: dict[str, str],
    runs: int,
    container: str | None,
    timeout: int,
    memory_limit: str,
) -> tuple[bool, str, list[dict[str, Any]]]:
    preload_so = ensure_preload_so(container=container)
    run_records: list[dict[str, Any]] = []

    for i in range(1, runs + 1):
        secret = generate_secret(secret_size)
        token = secrets.token_hex(8)
        cfg_content = f"{target_env}\n{secret.hex()}\n"
        env = dict(base_env)
        existing_preload = env.pop("LD_PRELOAD", None)
        env.pop("ORACLE_READ_CFG", None)
        preload_val = f"{preload_so}:{existing_preload}" if existing_preload else preload_so

        php_args = build_php_args(
            entry_target,
            memory_limit=memory_limit,
            cli_args=cli_args,
            container=container,
        )
        if container is not None:
            cfg_path = f"/tmp/read_oracle_cfg_{token}.txt"
            _container_write_file(container, cfg_path, cfg_content, mode="600")
            try:
                rc, stdout, stderr = _exec_cmd(
                    [
                        "sh", "-c",
                        'export LD_PRELOAD="$1" ORACLE_READ_CFG="$2"; shift 2; exec "$@"',
                        "_",
                        preload_val,
                        cfg_path,
                        binary_target,
                        *php_args,
                    ],
                    container=container,
                    env_vars=env,
                    timeout=timeout,
                )
            finally:
                _container_rm(container, [cfg_path])
        else:
            with tempfile.TemporaryDirectory(prefix="read_oracle_cfg_") as tmpdir:
                cfg_local = Path(tmpdir) / f"cfg_{token}.txt"
                cfg_local.write_text(cfg_content, encoding="utf-8")
                cfg_local.chmod(0o600)
                rc, stdout, stderr = _exec_cmd(
                    [
                        "sh", "-c",
                        'export LD_PRELOAD="$1" ORACLE_READ_CFG="$2"; shift 2; exec "$@"',
                        "_",
                        preload_val,
                        str(cfg_local),
                        binary_target,
                        *php_args,
                    ],
                    container=None,
                    env_vars=env,
                    timeout=timeout,
                )

        crashed = is_crash(rc, stdout + stderr)
        leaked = secret.hex() in stdout.lower()
        ok = (rc == 0) and not crashed and leaked
        run_records.append({
            "run": i,
            "rc": rc,
            "crashed": crashed,
            "leaked": leaked,
        })
        if crashed:
            status = "CRASH"
        elif rc != 0:
            status = f"rc={rc}"
        elif not leaked:
            status = "NO SECRET IN STDOUT"
        else:
            status = "ok"
        print(f"  clean run {i}/{runs}: rc={rc} {status}")
        if not ok:
            return (
                False,
                f"clean run {i}/{runs} failed (rc={rc}, crashed={crashed}, leaked={leaked})\n"
                f"{(stdout + stderr)[-500:]}",
                run_records,
            )

    return True, f"{runs}/{runs} clean runs exited 0 and leaked fresh {secret_size}B SECRET", run_records


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("id", help="bug id (filename stem under records/)")
    ap.add_argument(
        "-n", "--runs", type=int, default=5,
        help="GDB arbitrary-read verification runs (default 5)",
    )
    ap.add_argument(
        "--clean-runs", type=int, default=None,
        help="clean runs without GDB via LD_PRELOAD (default: same as --runs; 0 skips)",
    )
    ap.add_argument("--secret-size", type=int, default=16, help="random SECRET byte length (default 16)")
    ap.add_argument("--target-env", default="READ_TARGET_ADDR", help="env var carrying target address")
    ap.add_argument("--container", default=DEFAULT_CONTAINER)
    ap.add_argument(
        "--local", action="store_true",
        help="run php and gdb directly on the host instead of docker exec",
    )
    ap.add_argument("--spec", type=Path, default=None, help="path to UAF JSON spec")
    ap.add_argument("--no-spec", action="store_true", help="skip free_site/use_site UAF checks")
    ap.add_argument(
        "--require-spec", action="store_true",
        help="fail if no UAF spec is configured for this bug",
    )
    ap.add_argument(
        "--entry", type=Path, default=None,
        help="path to entry PHP script (default: records/testcases/<id>_read.php)",
    )
    ap.add_argument(
        "--allow-crash", action="store_true",
        help="allow non-zero exit or crash after printing SECRET.hex() in GDB runs (sets default clean-runs=0 unless specified)",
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
    if args.clean_runs is None:
        clean_runs = 0 if args.allow_crash else args.runs
    else:
        clean_runs = args.clean_runs
    if clean_runs < 0:
        raise SystemExit("error: --clean-runs must be >= 0")

    record_path = RECORDS_DIR / f"{args.id}.json"
    if not record_path.exists():
        raise SystemExit(f"error: record not found: {record_path}")
    record = json.loads(record_path.read_text(encoding="utf-8"))

    php_version = record.get("php_version")
    if not php_version:
        raise SystemExit(f"error: record {args.id} has no php_version")

    uaf_spec = load_optional_uaf_spec(
        args.id,
        record,
        args.spec,
        disable_spec=args.no_spec,
        require_spec=args.require_spec,
    )

    release_build = resolve_build(php_version, "release")
    if not release_build.exists():
        raise SystemExit(f"error: release build not found: {release_build}")
    src_dir = release_build.parents[3]

    entry_path = args.entry if args.entry is not None else (TESTCASES_DIR / f"{args.id}_read.php")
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

    total_phases = 2 if clean_runs > 0 else 1
    phases: list[tuple[str, bool, str, list[dict[str, Any]]]] = []

    pin_desc = f"pinned to {uaf_spec.free_site} -> {uaf_spec.use_site}" if uaf_spec else "unpinned"
    print(f"[{args.id}] phase 1/{total_phases}: GDB arbitrary-read oracle × {args.runs} ({pin_desc})")
    gdb_ok, gdb_detail, gdb_runs = phase_gdb_read(
        secret_size=args.secret_size,
        target_env=args.target_env,
        uaf_spec=uaf_spec,
        binary_target=binary_target,
        src_dir_target=src_dir_target,
        entry_target=entry_target,
        cli_args=cli_args,
        base_env=base_env,
        runs=args.runs,
        container=container,
        timeout=args.gdb_timeout,
        memory_limit=args.memory_limit,
        require_clean=not args.allow_crash,
    )
    phases.append(("gdb_read", gdb_ok, gdb_detail, gdb_runs))
    print(f"  {'PASS' if gdb_ok else 'FAIL'}: {gdb_detail.splitlines()[0]}\n")

    if clean_runs > 0:
        print(f"[{args.id}] phase 2/{total_phases}: clean-run check × {clean_runs} (no GDB)")
        clean_ok, clean_detail, clean_run_records = phase_clean_read(
            secret_size=args.secret_size,
            target_env=args.target_env,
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
        record["arbitrary_read"] = {
            "proven": all_pass,
            "oracle": "gdb_secret_read",
            "secret_size": args.secret_size,
            "target_env": args.target_env,
            "uaf_pinned": uaf_spec is not None,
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
