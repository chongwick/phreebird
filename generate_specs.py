#!/usr/bin/env python3
"""Generate specs/<id>.json files from ASan outputs in records/<id>.json.

Reads each record's ``reproduction.asan.sanitizer_report`` (when present and
reporting a ``heap-use-after-free``), resolves the ``free_site`` and
``use_site`` frames in ``php-src``, extracts candidate ``free_ptr`` and
``use_ptr`` C expressions from the corresponding source lines, and writes
``specs/<id>.json`` compatible with ``reclaim_oracle.py``, ``read_oracle_2.py``,
and ``write_oracle.py``.

Usage:
    python3 generate_specs.py [<id> ...] [--overwrite] [--dry-run]
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

PHREEBIRD_ROOT = Path(__file__).resolve().parent
RECORDS_DIR = PHREEBIRD_ROOT / "records"
SPECS_DIR = PHREEBIRD_ROOT / "specs"
PHP_SRC_DIR = PHREEBIRD_ROOT / "php-src"

# Matches an ASan stack frame: "#0 0x... in func_name file:line"
FRAME_RE = re.compile(r"^#\d+\s+0x[0-9a-fA-F]+\s+in\s+(\S+)\s+(\S+)$")

# Allocator / sanitizer functions to skip when locating the logical free site.
ALLOCATOR_FUNCS = {
    "__zend_free",
    "_efree",
    "_efree_size",
    "__zend_realloc",
    "_erealloc",
    "_safe_erealloc",
    "__zend_malloc",
    "_emalloc",
    "zend_mm_free_heap",
}

# Known free/dtor call patterns: func(ptr, ...)
FREE_CALL_RE = re.compile(
    r"\b(?:efree|efree_size|pefree|free|_efree|safe_erealloc|erealloc|perealloc|"
    r"SPL_LLIST_DELREF|xmlFreeNode|xmlFreeDoc|xmlXPathFreeContext|"
    r"xsltFreeStylesheet|xsltFreeTransformContext)\s*\("
)

# Known use-site macro/call patterns whose first argument is the target pointer.
USE_PTR_CALL_RE = re.compile(
    r"\b(?:Z_TYPE_P|Z_TYPE_INFO_P|Z_ISREF_P|Z_REFVAL_P|Z_OBJ_P|Z_OBJ_HT_P|"
    r"Z_STR_P|Z_ARRVAL_P|Z_COUNTED_P|Z_DVAL_P|Z_LVAL_P|"
    r"SPL_LLIST_CHECK_ADDREF|SPL_LLIST_ADDREF|SPL_LLIST_DELREF|"
    r"PHP_STREAM_CONTEXT|efree|strlen|i_zval_ptr_dtor|zval_ptr_dtor|"
    r"spl_object_storage_detach)\s*\("
)

# Known zval-by-value macros where the pointer is &arg.
ZVAL_VAL_MACRO_RE = re.compile(r"\b(?:Z_TRY_DELREF|Z_DELREF|Z_ADDREF|Z_TYPE)\s*\(")

# Simple member access: ident->field (or *ident->field)
ARROW_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*(?:->[A-Za-z_][A-Za-z0-9_]*)*)->[A-Za-z_][A-Za-z0-9_]*")

# Generic function call: func(arg1, ...)
GENERIC_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")

# HT_GET_DATA_ADDR(ht) macro expansion for GDB without -g3 macro info.
HT_GET_DATA_RE = re.compile(r"^HT_GET_DATA_ADDR\s*\(\s*([^)]+?)\s*\)$")

SIMPLE_EXPR_RE = re.compile(r"^[\*&]?[A-Za-z_][A-Za-z0-9_]*(?:->[A-Za-z_][A-Za-z0-9_]*)*$")


def _extract_first_arg(text: str, open_paren_idx: int) -> str | None:
    """Return the first comma-separated argument starting after '(' at open_paren_idx."""
    depth = 0
    start = open_paren_idx + 1
    for i in range(open_paren_idx, len(text)):
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                arg = text[start:i].strip()
                return arg or None
        elif ch == "," and depth == 1:
            arg = text[start:i].strip()
            return arg or None
    return None


def _strip_c_cast(expr: str) -> str:
    """Strip a leading C cast like '(xmlNodePtr) attrp' -> 'attrp'."""
    m = re.match(r"^\(\s*[A-Za-z_][A-Za-z0-9_\s\*]*\)\s*(.+)$", expr)
    if m:
        return m.group(1).strip()
    return expr


def _format_void_ptr(expr: str) -> str:
    """Format a C expression as '(void *)expr' suitable for GDB evaluation."""
    expr = _strip_c_cast(expr.strip())
    if expr.startswith("(void *)") or expr.startswith("(char*)") or expr.startswith("(char *)"):
        return expr
    if SIMPLE_EXPR_RE.match(expr):
        return f"(void *){expr}"
    return f"(void *)({expr})"


def _parse_frame(frame: str) -> tuple[str, str, int] | None:
    """Parse an ASan stack frame into (func, rel_path, line_num) if it has file:line."""
    m = FRAME_RE.match(frame.strip())
    if not m:
        return None
    func, loc = m.group(1), m.group(2)
    if ":" not in loc:
        return None
    rel_path, line_str = loc.rsplit(":", 1)
    if not line_str.isdigit():
        return None
    rel_path = rel_path.lstrip("./") if rel_path.startswith("./") else rel_path
    if rel_path.startswith("..") or rel_path.startswith("/") or rel_path.startswith("("):
        return None
    return func, rel_path, int(line_str)


def _is_impl_file(rel_path: str) -> bool:
    """Return True for .c/.re implementation files and zend_vm_execute.h."""
    return (
        rel_path.endswith(".c")
        or rel_path.endswith(".re")
        or rel_path == "Zend/zend_vm_execute.h"
    )


def _pick_site(
    frames: list[str],
    php_src: Path,
    skip_funcs: set[str],
    skip_files: set[str] = (),
) -> tuple[str, str, int] | None:
    """Pick the best (func, rel_path, line_num) frame from an ASan stack."""
    fallback: tuple[str, str, int] | None = None
    for raw in frames:
        parsed = _parse_frame(raw)
        if not parsed:
            continue
        func, rel_path, line_num = parsed
        if func.startswith("__interceptor_") or func in skip_funcs:
            continue
        if rel_path in skip_files:
            continue
        if not (php_src / rel_path).is_file():
            continue
        if _is_impl_file(rel_path):
            return parsed
        if fallback is None:
            fallback = parsed
    return fallback


def _read_source_line(php_src: Path, rel_path: str, line_num: int) -> str:
    """Read a single 1-based source line from php-src, returning '' on miss."""
    path = php_src / rel_path
    if not path.is_file():
        return ""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    idx = line_num - 1
    if 0 <= idx < len(lines):
        return lines[idx].strip()
    return ""


def _extract_free_ptr(line: str) -> tuple[str, bool]:
    """Extract free_ptr expression from a C source line.

    Returns (expr, confident).
    """
    if not line:
        return "TODO_FREE_PTR", False

    m = FREE_CALL_RE.search(line)
    if m:
        arg = _extract_first_arg(line, m.end() - 1)
        if arg:
            ht_m = HT_GET_DATA_RE.match(arg)
            if ht_m:
                ht = ht_m.group(1).strip()
                return f"(char*){ht}->arData - (unsigned int)(-(unsigned int){ht}->nTableMask) * 4", True
            return _format_void_ptr(arg), True

    # Fallback: first argument to any function call on the line (e.g. xmlAddChild(nodep, ...))
    for gm in GENERIC_CALL_RE.finditer(line):
        if gm.group(1) in ("if", "while", "for", "switch", "return", "sizeof", "EXPECTED", "UNEXPECTED"):
            continue
        arg = _extract_first_arg(line, gm.end() - 1)
        if arg:
            return _format_void_ptr(arg), False

    return "TODO_FREE_PTR", False


def _extract_use_ptr(line: str) -> tuple[str, bool]:
    """Extract use_ptr expression from a C source line.

    Returns (expr, confident).
    """
    if not line:
        return "TODO_USE_PTR", False

    m = USE_PTR_CALL_RE.search(line)
    if m:
        arg = _extract_first_arg(line, m.end() - 1)
        if arg:
            return _format_void_ptr(arg), True

    vm = ZVAL_VAL_MACRO_RE.search(line)
    if vm:
        arg = _extract_first_arg(line, vm.end() - 1)
        if arg:
            arg = _strip_c_cast(arg)
            if not arg.startswith("&"):
                arg = f"&{arg}"
            return _format_void_ptr(arg), True

    am = ARROW_RE.search(line)
    if am:
        base = am.group(1)
        return _format_void_ptr(base), True

    return "TODO_USE_PTR", False


def build_spec_from_record(
    record: dict[str, Any],
    php_src: Path = PHP_SRC_DIR,
) -> tuple[dict[str, Any] | None, str, list[str]]:
    """Build a spec dict from a record JSON dict.

    Returns (spec_or_none, status_reason, warnings).
    """
    asan = record.get("reproduction", {}).get("asan", {})
    sr = asan.get("sanitizer_report")
    if not isinstance(sr, dict):
        return None, "no sanitizer_report", []

    bug_class = sr.get("bug_class")
    if bug_class != "heap-use-after-free":
        return None, f"bug_class={bug_class!r} (not heap-use-after-free)", []

    access_offset = sr.get("offset_bytes")
    access_size = sr.get("access_size")
    if not isinstance(access_offset, int) or access_offset < 0:
        return None, f"invalid offset_bytes={access_offset!r}", []
    if not isinstance(access_size, int) or access_size < 1:
        return None, f"invalid access_size={access_size!r}", []

    stacks = sr.get("stacks", {})
    fault_frames = stacks.get("fault", [])
    freed_frames = stacks.get("freed", [])

    use_frame = _pick_site(fault_frames, php_src, skip_funcs=set())
    if use_frame is None:
        return None, "no php-src frame in fault stack", []

    free_frame = _pick_site(
        freed_frames,
        php_src,
        skip_funcs=ALLOCATOR_FUNCS,
        skip_files={"Zend/zend_alloc.c"},
    )
    if free_frame is None:
        return None, "no php-src frame in freed stack", []

    _, use_file, use_line = use_frame
    _, free_file, free_line = free_frame

    free_src_line = _read_source_line(php_src, free_file, free_line)
    use_src_line = _read_source_line(php_src, use_file, use_line)

    warnings: list[str] = []
    free_ptr, free_ok = _extract_free_ptr(free_src_line)
    if not free_ok:
        warnings.append(f"free_ptr low-confidence from {free_file}:{free_line} ({free_src_line!r})")

    use_ptr, use_ok = _extract_use_ptr(use_src_line)
    if not use_ok:
        warnings.append(f"use_ptr low-confidence from {use_file}:{use_line} ({use_src_line!r})")

    spec = {
        "free_site": f"{free_file}:{free_line}",
        "use_site": f"{use_file}:{use_line}",
        "access_offset": access_offset,
        "access_size": access_size,
        "free_ptr": free_ptr,
        "use_ptr": use_ptr,
        "canary_encoding": "hex",
    }
    return spec, "ok", warnings


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("ids", nargs="*", help="optional bug IDs (default: all records/*.json)")
    ap.add_argument("--records-dir", type=Path, default=RECORDS_DIR)
    ap.add_argument("--specs-dir", type=Path, default=SPECS_DIR)
    ap.add_argument("--php-src", type=Path, default=PHP_SRC_DIR)
    ap.add_argument("--overwrite", action="store_true", help="overwrite existing specs/<id>.json")
    ap.add_argument("--dry-run", action="store_true", help="print actions without writing files")
    args = ap.parse_args()

    if args.ids:
        record_paths = [args.records_dir / f"{bid}.json" for bid in args.ids]
    else:
        record_paths = sorted(args.records_dir.glob("*.json"))

    if not args.dry_run:
        args.specs_dir.mkdir(parents=True, exist_ok=True)

    generated = 0
    skipped = 0
    for rec_path in record_paths:
        if not rec_path.is_file():
            print(f"[skip] {rec_path.stem}: record file not found ({rec_path})")
            skipped += 1
            continue

        record = json.loads(rec_path.read_text(encoding="utf-8"))
        bug_id = str(record.get("id") or rec_path.stem)
        out_path = args.specs_dir / f"{bug_id}.json"

        if out_path.exists() and not args.overwrite:
            print(f"[skip] {bug_id}: {out_path.relative_to(PHREEBIRD_ROOT)} already exists")
            skipped += 1
            continue

        spec, reason, warnings = build_spec_from_record(record, php_src=args.php_src)
        if spec is None:
            print(f"[skip] {bug_id}: {reason}")
            skipped += 1
            continue

        if not args.dry_run:
            out_path.write_text(json.dumps(spec, indent=4) + "\n", encoding="utf-8")

        tag = "[dry-run]" if args.dry_run else "[write]"
        warn_suffix = f" (WARN: {'; '.join(warnings)})" if warnings else ""
        print(
            f"{tag} {bug_id}: {spec['free_site']} -> {spec['use_site']} "
            f"(off={spec['access_offset']}, sz={spec['access_size']}, "
            f"free_ptr={spec['free_ptr']!r}, use_ptr={spec['use_ptr']!r}){warn_suffix}"
        )
        generated += 1

    print(f"\nDone: {generated} generated, {skipped} skipped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
