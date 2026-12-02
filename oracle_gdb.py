"""GDB Python script for the reclaim oracle.

Sourced via: gdb -batch -x oracle_gdb.py --args <php> <testcase>

Config from environment variables (set by reclaim_oracle.py):
  RECLAIM_CANARY        hex-encoded canary (8+ bytes)
  ORACLE_FREE_SITE      breakpoint location for the free (file:line or symbol)
  ORACLE_USE_SITE       breakpoint location for the stale access
  ORACLE_ACCESS_OFFSET  byte offset within freed allocation
  ORACLE_ACCESS_SIZE    bytes to compare against canary prefix
  ORACLE_FREE_PTR_EXPR  GDB expr yielding freed pointer P at free_site
  ORACLE_USE_PTR_EXPR   GDB expr yielding stale base pointer P at use_site
  ORACLE_RESULT_FILE    path to write JSON result
"""

import gdb
import json
import os

canary = bytes.fromhex(os.environ["RECLAIM_CANARY"])
access_offset = int(os.environ["ORACLE_ACCESS_OFFSET"])
access_size = int(os.environ["ORACLE_ACCESS_SIZE"])
free_ptr_expr = os.environ["ORACLE_FREE_PTR_EXPR"]
use_ptr_expr = os.environ["ORACLE_USE_PTR_EXPR"]
result_file = os.environ["ORACLE_RESULT_FILE"]

freed_ptrs = set()
state = {
    "free_bp_hits": 0,
    "use_bp_hits": 0,
    "pre_canary_hit": False,
    "use_ptr_was_freed": False,
    "canary_matched": False,
    "errors": [],
}


def _eval_ptr(expr):
    """Evaluate a GDB expression and return it as an integer address."""
    return int(gdb.parse_and_eval(f"(unsigned long)({expr})"))


class FreeSiteBP(gdb.Breakpoint):
    """Capture freed pointer P; assert canary not already at P+offset."""

    def stop(self):
        try:
            p = _eval_ptr(free_ptr_expr)
            freed_ptrs.add(p)
            state["free_bp_hits"] += 1
            mem = bytes(gdb.selected_inferior().read_memory(
                p + access_offset, access_size))
            if mem == canary[:access_size]:
                state["pre_canary_hit"] = True
        except gdb.MemoryError:
            pass
        except Exception as e:
            if len(state["errors"]) < 10:
                state["errors"].append(f"free: {e}")
        return False


class UseSiteBP(gdb.Breakpoint):
    """Verify stale pointer is in freed set and canary is at P+offset."""

    def stop(self):
        if state["canary_matched"]:
            return False
        try:
            p = _eval_ptr(use_ptr_expr)
            state["use_bp_hits"] += 1
            if p in freed_ptrs:
                state["use_ptr_was_freed"] = True
                mem = bytes(gdb.selected_inferior().read_memory(
                    p + access_offset, access_size))
                if mem == canary[:access_size]:
                    state["canary_matched"] = True
        except gdb.MemoryError:
            pass
        except Exception as e:
            if len(state["errors"]) < 10:
                state["errors"].append(f"use: {e}")
        return False


def write_result():
    out = {
        "freed_count": len(freed_ptrs),
        "free_bp_hits": state["free_bp_hits"],
        "use_bp_hits": state["use_bp_hits"],
        "pre_canary_hit": state["pre_canary_hit"],
        "use_ptr_was_freed": state["use_ptr_was_freed"],
        "canary_matched": state["canary_matched"],
    }
    if state["errors"]:
        out["errors"] = state["errors"][:10]
    try:
        out["exit_code"] = int(gdb.parse_and_eval("$_exitcode"))
    except Exception:
        out["exit_code"] = None
    with open(result_file, "w") as f:
        json.dump(out, f)


gdb.execute("set pagination off")
gdb.execute("set confirm off")
gdb.execute("handle SIGSEGV nostop pass")
gdb.execute("handle SIGABRT nostop pass")
gdb.execute("handle SIGBUS nostop pass")

FreeSiteBP(os.environ["ORACLE_FREE_SITE"])
UseSiteBP(os.environ["ORACLE_USE_SITE"])

try:
    gdb.execute("run")
except gdb.error as e:
    state["errors"].append(f"run: {e}")

write_result()
