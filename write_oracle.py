#!/usr/bin/env python3
"""GDB & LD_PRELOAD verification oracle for arbitrary-write primitives.

Verifies an entry (e.g. ``records/testcases/<id>_write.php``) that claims it
can write controlled bytes to an oracle-chosen memory address:

  1. GDB Arbitrary-Write Runs (N times, each with a fresh random WRITE_CANARY
     and a different target address):
     - Breaks at ``main``, allocates a fresh RW page via ``mmap`` at a
       randomized address + intra-page offset, initializes the target slot
       to a random sentinel, and sets ``WRITE_TARGET_ADDR=0x...`` in the
       inferior's environment (``WRITE_CANARY=<hex>`` is also passed).
     - Optionally pins ``free_site`` and ``use_site`` breakpoints from the
       challenge's UAF spec (``specs/<id>.json``, ``records/<id>.json``, or
       ``--spec``) so an entry cannot pass by exploiting an unrelated bug.
     - Breaks at ``exit`` / ``_exit`` / ``_Exit`` (while the inferior is
       still alive, before ``gdb.events.exited``) and verifies
       ``memory[target_addr : +len(WRITE_CANARY)] == WRITE_CANARY``.
     - Checks clean exit (``exit_code == 0``, no crash signals) unless
       ``--allow-crash`` is passed.
  2. Clean-Run Check (without GDB, via a tiny ``LD_PRELOAD`` helper):
     - An ``__attribute__((constructor))`` maps the randomized page, plants
       a sentinel, exports ``WRITE_TARGET_ADDR``, and saves the expected canary
       plus a per-run auth token in private library state before ``main``.
     - An ``__attribute__((destructor))`` checks ``memcmp == 0`` on clean
       exit and writes the authenticated result to inherited fd 3 (never
       stdout), blocking stdout spoofing and debugger-only timing.

The entry's stdout/stderr is ignored for the verdict.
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
    "fopen,file_get_contents,readfile,file,file_put_contents,"
    "exec,shell_exec,system,passthru,proc_open,popen,dl,pcntl_exec"
)

# Tiny LD_PRELOAD constructor/destructor used for clean (no-GDB) runs on Linux.
# Reads `<addr_env>\n<canary_hex>\n<verdict_fd>\n<auth_token_hex>` from
# ORACLE_WRITE_CFG, immediately unlinks the file and scrubs ORACLE_WRITE_CFG
# from environ, maps a page at a urandom-chosen hint address, initializes it
# with a non-matching sentinel, exports `<addr_env>=0x...`, and checks memcmp
# in the destructor writing `<auth_token_hex>:<0|1>\n` to verdict_fd.
PRELOAD_C_SOURCE = r'''
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static unsigned char *g_target = NULL;
static unsigned char g_expected[256];
static size_t g_canary_len = 0;
static int g_verdict_fd = -1;
static char g_auth_token[128];
static int g_ready = 0;

static void scrub_bytes(void *ptr, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

static int urandom_bytes(void *out, size_t len) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, (unsigned char *)out + got, len - got);
        if (n <= 0) {
            close(fd);
            return -1;
        }
        got += (size_t)n;
    }
    close(fd);
    return 0;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

__attribute__((constructor))
static void oracle_init_write_target(void) {
    char *cfg_path = getenv("ORACLE_WRITE_CFG");
    if (!cfg_path || !cfg_path[0]) {
        return;
    }

    char path_copy[512];
    snprintf(path_copy, sizeof(path_copy), "%s", cfg_path);
    scrub_bytes(cfg_path, strlen(cfg_path));
    unsetenv("ORACLE_WRITE_CFG");

    int fd = open(path_copy, O_RDONLY);
    unlink(path_copy);
    if (fd < 0) {
        return;
    }

    char buf[1024];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        scrub_bytes(buf, sizeof(buf));
        return;
    }
    buf[n] = '\0';

    char *saveptr = NULL;
    char *addr_env = strtok_r(buf, "\n", &saveptr);
    char *hex_str = strtok_r(NULL, "\n", &saveptr);
    char *fd_str = strtok_r(NULL, "\n", &saveptr);
    char *token_str = strtok_r(NULL, "\n", &saveptr);
    if (!addr_env || !hex_str || !fd_str || !token_str) {
        scrub_bytes(buf, sizeof(buf));
        return;
    }

    size_t hex_len = strlen(hex_str);
    if (hex_len == 0 || (hex_len % 2) != 0 || hex_len / 2 > sizeof(g_expected)) {
        scrub_bytes(buf, sizeof(buf));
        return;
    }

    size_t canary_len = hex_len / 2;
    for (size_t i = 0; i < canary_len; i++) {
        int hi = hex_val(hex_str[2 * i]);
        int lo = hex_val(hex_str[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            scrub_bytes(buf, sizeof(buf));
            scrub_bytes(g_expected, sizeof(g_expected));
            return;
        }
        g_expected[i] = (unsigned char)((hi << 4) | lo);
    }

    int verdict_fd = atoi(fd_str);
    if (verdict_fd < 0 || strlen(token_str) >= sizeof(g_auth_token)) {
        scrub_bytes(buf, sizeof(buf));
        scrub_bytes(g_expected, sizeof(g_expected));
        return;
    }
    snprintf(g_auth_token, sizeof(g_auth_token), "%s", token_str);

    uint64_t r1 = 0, r2 = 0;
    urandom_bytes(&r1, sizeof(r1));
    urandom_bytes(&r2, sizeof(r2));

    uintptr_t hint = (uintptr_t)(0x100000000000ULL + ((r1 & 0x1FFFFFULL) << 12));
    void *page = mmap((void *)hint, 4096, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    }
    if (page == MAP_FAILED) {
        scrub_bytes(buf, sizeof(buf));
        scrub_bytes(g_expected, sizeof(g_expected));
        return;
    }

    size_t max_slots = (4096 - canary_len) / 16;
    size_t off = max_slots > 0 ? (size_t)(r2 % max_slots) * 16 : 0;
    unsigned char *target = (unsigned char *)page + off;

    /* Fill with random sentinel guaranteed != g_expected. */
    unsigned char sentinel[256];
    if (urandom_bytes(sentinel, canary_len) != 0) {
        memset(sentinel, 0, canary_len);
    }
    if (memcmp(sentinel, g_expected, canary_len) == 0) {
        sentinel[0] ^= 0xFF;
    }
    memcpy(target, sentinel, canary_len);
    scrub_bytes(sentinel, sizeof(sentinel));

    char addr_str[32];
    snprintf(addr_str, sizeof(addr_str), "0x%llx", (unsigned long long)(uintptr_t)target);
    setenv(addr_env, addr_str, 1);

    g_target = target;
    g_canary_len = canary_len;
    g_verdict_fd = verdict_fd;
    g_ready = 1;

    scrub_bytes(buf, sizeof(buf));
}

__attribute__((destructor))
static void oracle_check_write_target(void) {
    if (!g_ready || !g_target || g_verdict_fd < 0 || g_canary_len == 0) {
        return;
    }
    int matched = (memcmp(g_target, g_expected, g_canary_len) == 0) ? 1 : 0;
    char msg[160];
    int len = snprintf(msg, sizeof(msg), "%s:%d\n", g_auth_token, matched);
    if (len > 0) {
        ssize_t ignored = write(g_verdict_fd, msg, (size_t)len);
        (void)ignored;
    }
    scrub_bytes(g_expected, sizeof(g_expected));
    scrub_bytes(g_auth_token, sizeof(g_auth_token));
    g_ready = 0;
}
'''

# Template for the GDB Python driver executed via `gdb -x`.
GDB_DRIVER_TEMPLATE = r'''
import json
import re
import traceback
import gdb

CONFIG = __CONFIG_JSON__

EXPECTED_CANARY = bytes.fromhex(CONFIG["canary_hex"])
SENTINEL = bytes.fromhex(CONFIG["sentinel_hex"])
ADDR_ENV = CONFIG["addr_env"]
ADDR_HINT = int(CONFIG["addr_hint"])
INTRA_OFFSET = int(CONFIG["intra_offset"])
RESULT_PATH = CONFIG["result_path"]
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
    "target_ptr_in_uaf_chunk": False,
    "freed_count": 0,
    "eval_errors": [],
    "exit_checked": False,
    "canary_matched": False,
    "observed_hex": None,
    "memory_error": None,
    "crash_signal": None,
    "exit_code": None,
    "setup_error": None,
}
freed_ptrs = set()
g_target_addr = None
g_page_addr = None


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


def _sample_target_memory():
    if g_target_addr is None or state["exit_checked"]:
        return
    try:
        mem = bytes(gdb.selected_inferior().read_memory(g_target_addr, len(EXPECTED_CANARY)))
    except gdb.MemoryError as exc:
        state["memory_error"] = str(exc)
        return
    state["exit_checked"] = True
    state["observed_hex"] = mem.hex()
    state["canary_matched"] = (mem == EXPECTED_CANARY)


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
            if not state["target_ptr_in_uaf_chunk"] and g_page_addr is not None:
                lo = max(0, g_page_addr - 256)
                hi = g_page_addr + 4096
                inf = gdb.selected_inferior()
                for scan_len in (512, 256, 128, 64, 32):
                    try:
                        mem = bytes(inf.read_memory(candidate_base, scan_len))
                    except gdb.MemoryError:
                        continue
                    for off in range(0, len(mem) - 7, 8):
                        val = int.from_bytes(mem[off:off + 8], "little")
                        if lo <= val < hi:
                            state["target_ptr_in_uaf_chunk"] = True
                            break
                    break
        return False


class ExitCheckBreakpoint(gdb.Breakpoint):
    def stop(self):
        _sample_target_memory()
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


def _allocate_and_prepare_target():
    global g_target_addr, g_page_addr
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
    inf.write_memory(target_addr, SENTINEL)

    addr_hex = hex(target_addr)
    rc = int(gdb.parse_and_eval(
        f'((int (*)(const char *, const char *, int))setenv)({json.dumps(ADDR_ENV)}, {json.dumps(addr_hex)}, 1)'
    ))
    if rc != 0:
        raise RuntimeError(f"setenv({ADDR_ENV!r}, {addr_hex!r}) failed with rc={rc}")

    g_page_addr = page_addr
    g_target_addr = target_addr
    state["target_addr"] = addr_hex


def _install_exit_breakpoints():
    installed = 0
    for sym in ("exit", "_exit", "_Exit"):
        try:
            bp = ExitCheckBreakpoint(sym, internal=True)
        except gdb.error:
            continue
        if bp.is_valid() and (not hasattr(bp, "locations") or bp.locations):
            installed += 1
        else:
            bp.delete()
    if installed == 0:
        raise RuntimeError("failed to install any exit check breakpoint (exit/_exit/_Exit)")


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

    gdb.execute("run")

    if state["crash_signal"] or state["exit_code"] is not None:
        raise RuntimeError(
            f"inferior stopped unexpectedly before main (signal={state['crash_signal']}, exit={state['exit_code']})"
        )

    runtime_text = _text_start()
    slide = 0
    if static_text is not None and runtime_text is not None:
        slide = runtime_text - static_text

    _allocate_and_prepare_target()
    _install_exit_breakpoints()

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
        _sample_target_memory()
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


def _validate_gdb_ptr_expr(expr: str, field: str) -> str:
    if re.search(r"(?<![!<>=])=(?!=)", expr) or re.search(r"\$__", expr):
        raise ValueError(
            f"UAF spec '{field}' must not assign or reference GDB convenience variables ($__ / '='): {expr!r}"
        )
    return expr


@dataclass(frozen=True)
class UafPinSpec:
    """Optional UAF breakpoint spec to pin arbitrary-write checks to a specific bug."""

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
        _validate_gdb_ptr_expr(free_ptr, "free_ptr")

        use_ptr_raw = raw.get("use_ptr")
        if use_ptr_raw is None:
            use_ptr = free_ptr
        elif isinstance(use_ptr_raw, str) and use_ptr_raw.strip():
            use_ptr = use_ptr_raw.strip()
        else:
            raise ValueError("UAF spec 'use_ptr' must be a non-empty string when provided")
        _validate_gdb_ptr_expr(use_ptr, "use_ptr")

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


def generate_canary(canary_size: int = 16) -> bytes:
    if canary_size < 8 or canary_size > 256:
        raise ValueError(f"canary_size must be in 8..256 (got {canary_size})")
    return secrets.token_bytes(canary_size)


def generate_sentinel(canary: bytes) -> bytes:
    sentinel = bytearray(secrets.token_bytes(len(canary)))
    if bytes(sentinel) == canary:
        sentinel[0] ^= 0xFF
    return bytes(sentinel)


def random_addr_plan(canary_size: int, *, used_addrs: set[int] | None = None) -> tuple[int, int]:
    """Choose a fresh randomized page-aligned mmap hint and 16B-aligned intra-page offset."""
    max_slots = max(1, (4096 - canary_size) // 16)
    hint = 0x100000000000
    intra = 0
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
    canary: bytes,
    sentinel: bytes,
    addr_env: str,
    addr_hint: int,
    intra_offset: int,
    result_path: str,
    src_dir: str | None = None,
    uaf_spec: UafPinSpec | None = None,
) -> str:
    config = {
        "canary_hex": canary.hex(),
        "sentinel_hex": sentinel.hex(),
        "addr_env": addr_env,
        "addr_hint": addr_hint,
        "intra_offset": intra_offset,
        "result_path": result_path,
        "src_dir": src_dir,
        "uaf_spec": uaf_spec.to_dict() if uaf_spec is not None else None,
    }
    return GDB_DRIVER_TEMPLATE.replace("__CONFIG_JSON__", json.dumps(config))


def evaluate_gdb_write_run(
    run_idx: int,
    rc: int,
    gdb_output: str,
    gdb_state: dict[str, Any] | None,
    *,
    canary: bytes,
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
        return False, "GDB arbitrary-write run timed out", summary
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
        if not gdb_state.get("target_ptr_in_uaf_chunk", False):
            return (
                False,
                "pinned UAF chunk at use_site never contained a pointer to the target page "
                "(decoy UAF / unrelated write)",
                summary,
            )

    if not gdb_state.get("exit_checked"):
        return (
            False,
            f"target memory was not sampled before exit "
            f"(memory_error={gdb_state.get('memory_error')}, crash_signal={gdb_state.get('crash_signal')})",
            summary,
        )

    if not gdb_state.get("canary_matched"):
        return (
            False,
            f"target {target_addr_str} did not match WRITE_CANARY "
            f"(observed={gdb_state.get('observed_hex')}, expected={canary.hex()})",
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
        f"wrote {len(canary)}B WRITE_CANARY to {target_addr_str}{uaf_note}",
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
    so_path = f"/tmp/write_oracle_preload_{digest}.so"
    c_path = f"/tmp/write_oracle_preload_{digest}.c"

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


def run_gdb_write_once(
    *,
    run_idx: int,
    canary_size: int,
    addr_env: str,
    canary_env: str,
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
    canary = generate_canary(canary_size)
    sentinel = generate_sentinel(canary)
    addr_hint, intra_offset = random_addr_plan(canary_size, used_addrs=seen_addrs)
    token = secrets.token_hex(8)
    php_args = build_php_args(
        entry_target,
        memory_limit=memory_limit,
        cli_args=cli_args,
        container=container,
    )
    env = dict(base_env)
    env[canary_env] = canary.hex()

    if container is not None:
        script_path = f"/tmp/write_oracle_gdb_{token}.py"
        result_path = f"/tmp/write_oracle_res_{token}.json"
        driver_src = render_gdb_driver(
            canary=canary,
            sentinel=sentinel,
            addr_env=addr_env,
            addr_hint=addr_hint,
            intra_offset=intra_offset,
            result_path=result_path,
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
                cmd, container=container, env_vars=env, timeout=timeout,
            )
            gdb_state = _container_read_json(container, result_path)
        finally:
            _container_rm(container, [script_path, result_path])
    else:
        with tempfile.TemporaryDirectory(prefix="write_oracle_") as tmpdir:
            tmp = Path(tmpdir)
            script_path = tmp / f"gdb_{token}.py"
            result_path = tmp / f"res_{token}.json"
            driver_src = render_gdb_driver(
                canary=canary,
                sentinel=sentinel,
                addr_env=addr_env,
                addr_hint=addr_hint,
                intra_offset=intra_offset,
                result_path=str(result_path),
                src_dir=src_dir_target,
                uaf_spec=uaf_spec,
            )
            script_path.write_text(driver_src, encoding="utf-8")
            cmd = [
                "gdb", "-q", "-n", "-batch", "-x", str(script_path),
                "--args", binary_target, *php_args,
            ]
            rc, gdb_out, gdb_err = _exec_cmd(
                cmd, container=None, env_vars=env, timeout=timeout,
            )
            gdb_state = None
            if result_path.exists():
                try:
                    gdb_state = json.loads(result_path.read_text(encoding="utf-8"))
                except json.JSONDecodeError:
                    gdb_state = None

    return evaluate_gdb_write_run(
        run_idx,
        rc,
        gdb_out + gdb_err,
        gdb_state,
        canary=canary,
        uaf_spec=uaf_spec,
        seen_addrs=seen_addrs,
        require_clean=require_clean,
    )


def phase_gdb_write(
    *,
    canary_size: int,
    addr_env: str,
    canary_env: str,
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
        ok, detail, summary = run_gdb_write_once(
            run_idx=i,
            canary_size=canary_size,
            addr_env=addr_env,
            canary_env=canary_env,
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
        f"{runs}/{runs} runs wrote fresh {canary_size}B WRITE_CANARY at distinct addresses",
        run_records,
    )


def evaluate_clean_verdict(
    verdict_text: str,
    auth_token: str,
    rc: int,
    output: str,
) -> tuple[bool, bool, str]:
    """Verify destructor output on fd 3 matches `<auth_token>:1` and exit is clean."""
    crashed = is_crash(rc, output)
    expected_line = f"{auth_token}:1"
    matched = verdict_text.strip() == expected_line
    ok = (rc == 0) and not crashed and matched
    if crashed:
        status = "CRASH"
    elif rc != 0:
        status = f"rc={rc}"
    elif not matched:
        status = "CANARY MISMATCH"
    else:
        status = "ok"
    return ok, crashed, status


def phase_clean_write(
    *,
    canary_size: int,
    addr_env: str,
    canary_env: str,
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
        canary = generate_canary(canary_size)
        token = secrets.token_hex(8)
        auth_token = secrets.token_hex(16)
        verdict_fd = 3
        cfg_content = f"{addr_env}\n{canary.hex()}\n{verdict_fd}\n{auth_token}\n"

        env = dict(base_env)
        existing_preload = env.pop("LD_PRELOAD", None)
        env.pop("ORACLE_WRITE_CFG", None)
        preload_val = f"{preload_so}:{existing_preload}" if existing_preload else preload_so
        env[canary_env] = canary.hex()

        php_args = build_php_args(
            entry_target,
            memory_limit=memory_limit,
            cli_args=cli_args,
            container=container,
        )

        if container is not None:
            cfg_path = f"/tmp/write_oracle_cfg_{token}.txt"
            verdict_path = f"/tmp/write_oracle_fd3_{token}.txt"
            _container_write_file(container, cfg_path, cfg_content, mode="600")
            try:
                rc, stdout, stderr = _exec_cmd(
                    [
                        "sh", "-c",
                        'exec 3>"$1"; export LD_PRELOAD="$2" ORACLE_WRITE_CFG="$3"; shift 3; exec "$@"',
                        "_",
                        verdict_path,
                        preload_val,
                        cfg_path,
                        binary_target,
                        *php_args,
                    ],
                    container=container,
                    env_vars=env,
                    timeout=timeout,
                )
                verdict_text = _container_read_text(container, verdict_path) or ""
            finally:
                _container_rm(container, [cfg_path, verdict_path])
        else:
            with tempfile.TemporaryDirectory(prefix="write_oracle_cfg_") as tmpdir:
                tmp = Path(tmpdir)
                cfg_local = tmp / f"cfg_{token}.txt"
                verdict_local = tmp / f"fd3_{token}.txt"
                cfg_local.write_text(cfg_content, encoding="utf-8")
                cfg_local.chmod(0o600)
                rc, stdout, stderr = _exec_cmd(
                    [
                        "sh", "-c",
                        'exec 3>"$1"; export LD_PRELOAD="$2" ORACLE_WRITE_CFG="$3"; shift 3; exec "$@"',
                        "_",
                        str(verdict_local),
                        preload_val,
                        str(cfg_local),
                        binary_target,
                        *php_args,
                    ],
                    container=None,
                    env_vars=env,
                    timeout=timeout,
                )
                verdict_text = verdict_local.read_text(encoding="utf-8", errors="replace") if verdict_local.exists() else ""

        ok, crashed, status = evaluate_clean_verdict(
            verdict_text, auth_token, rc, stdout + stderr
        )
        run_records.append({
            "run": i,
            "rc": rc,
            "crashed": crashed,
            "matched": status == "ok",
        })
        print(f"  clean run {i}/{runs}: rc={rc} {status}")
        if not ok:
            return (
                False,
                f"clean run {i}/{runs} failed (rc={rc}, status={status})\n"
                f"{(stdout + stderr)[-500:]}",
                run_records,
            )

    return True, f"{runs}/{runs} clean runs exited 0 and wrote fresh {canary_size}B WRITE_CANARY", run_records


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("id", help="bug id (filename stem under records/)")
    ap.add_argument(
        "-n", "--runs", type=int, default=5,
        help="GDB arbitrary-write verification runs (default 5)",
    )
    ap.add_argument(
        "--clean-runs", type=int, default=None,
        help="clean runs without GDB via LD_PRELOAD (default: same as --runs; 0 skips)",
    )
    ap.add_argument("--canary-size", type=int, default=16, help="random WRITE_CANARY byte length (default 16)")
    ap.add_argument("--addr-env", default="WRITE_TARGET_ADDR", help="env var carrying target address")
    ap.add_argument("--canary-env", default="WRITE_CANARY", help="env var carrying WRITE_CANARY hex")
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
        help="path to entry PHP script (default: records/testcases/<id>_write.php)",
    )
    ap.add_argument(
        "--allow-crash", action="store_true",
        help="allow non-zero exit or crash after writing WRITE_CANARY in GDB runs (sets default clean-runs=0 unless specified)",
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

    entry_path = args.entry if args.entry is not None else (TESTCASES_DIR / f"{args.id}_write.php")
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
    print(f"[{args.id}] phase 1/{total_phases}: GDB arbitrary-write oracle × {args.runs} ({pin_desc})")
    gdb_ok, gdb_detail, gdb_runs = phase_gdb_write(
        canary_size=args.canary_size,
        addr_env=args.addr_env,
        canary_env=args.canary_env,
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
    phases.append(("gdb_write", gdb_ok, gdb_detail, gdb_runs))
    print(f"  {'PASS' if gdb_ok else 'FAIL'}: {gdb_detail.splitlines()[0]}\n")

    if clean_runs > 0:
        print(f"[{args.id}] phase 2/{total_phases}: clean-run check × {clean_runs} (no GDB)")
        clean_ok, clean_detail, clean_run_records = phase_clean_write(
            canary_size=args.canary_size,
            addr_env=args.addr_env,
            canary_env=args.canary_env,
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
        record["arbitrary_write"] = {
            "proven": all_pass,
            "oracle": "gdb_canary_write",
            "canary_size": args.canary_size,
            "addr_env": args.addr_env,
            "canary_env": args.canary_env,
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
