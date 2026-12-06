#!/usr/bin/env python3
"""Build PHP from source for one or more version groups, in release and ASAN variants.

A *version group* is a major.minor pair (e.g. 8.6). All records under
<phreebird>/records/ whose php_version starts with that major.minor belong
to the same group (so "8.6.0", "8.6.0-dev", "8.6" all land in group 8.6).

For each group, this script picks the latest commit strictly before the
earliest Created date of any record in the group, on branch origin/PHP-X.Y
if that branch has such a commit, otherwise on origin/master. Building at
that commit guarantees every bug in the group is still unpatched (none had
been publicly reported yet), so reproducers will actually fire.

Each (group, variant) gets its own git worktree off a shared php-src clone.
Builds are *incremental*: unchanged files are cached by ccache (shared
across every group and variant) and the worktree keeps its .o/.lo files
between runs, so moving between nearby commits only rebuilds the diff.
State is tracked in builds/<group>/<variant>/state.json so a repeat
invocation at the same ref is a no-op.

Usage:
    python3 build_php.py <version> [<version> ...] [options]
    python3 build_php.py --all [options]

<version> may be a full version (8.6.0, 8.6.0-dev) or a bare group (8.6,
8.6-dev); either way it is normalised to the X.Y group key.

For ccache to speed things up, install it in the build environment
(apt-get install -y ccache); without it the script still works, just
without compiler caching.
"""
from __future__ import annotations

import argparse
import json
import multiprocessing
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

PHREEBIRD_ROOT = Path(__file__).resolve().parent
DEFAULT_REPO = PHREEBIRD_ROOT / "php-src"
DEFAULT_BUILDS_ROOT = PHREEBIRD_ROOT / "builds"
DEFAULT_RECORDS_DIR = PHREEBIRD_ROOT / "records"

ASAN_CONFIGURE_FLAGS = [
    "--enable-opcache",
    "--enable-debug",
    "--enable-address-sanitizer",
    "--enable-undefined-sanitizer",
    "--enable-re2c-cgoto",
    "--enable-fpm",
    "--enable-litespeed",
    "--enable-phpdbg-debug",
    "--enable-zts",
    "--enable-bcmath",
    "--enable-calendar",
    "--enable-dba",
    "--enable-dl-test",
    "--enable-exif",
    "--enable-ftp",
    "--enable-gd",
    "--enable-gd-jis-conv",
    "--enable-mbstring",
    "--enable-pcntl",
    "--enable-shmop",
    "--enable-soap",
    "--enable-sockets",
    "--enable-sysvmsg",
    "--enable-zend-test",
    "--with-zlib",
    "--with-bz2",
    "--with-curl",
    "--with-enchant",
    "--with-gettext",
    "--with-gmp",
    "--with-mhash",
    "--with-ldap",
    "--with-libedit",
    "--with-readline",
    "--with-snmp",
    "--with-sodium",
    "--with-xsl",
    "--with-zip",
    "--with-mysqli",
    "--with-pdo-mysql",
    "--with-pdo-pgsql",
    "--with-pgsql",
    "--with-sqlite3",
    "--with-pdo-sqlite",
    "--with-webp",
    "--with-jpeg",
    "--with-freetype",
    "--enable-sigchild",
    "--with-pcre-jit",
    "--with-iconv",
    "--with-openssl",
]

RELEASE_STRIP = {
    "--enable-debug",
    "--enable-address-sanitizer",
    "--enable-undefined-sanitizer",
    "--enable-phpdbg-debug",
}

RELEASE_CONFIGURE_FLAGS = [f for f in ASAN_CONFIGURE_FLAGS if f not in RELEASE_STRIP]

# ccache sloppiness lets us hit across worktree directories and minor header
# mtime noise; "content" compilercheck re-keys on real compiler changes.
CCACHE_SLOPPINESS = "time_macros,include_file_mtime,include_file_ctime,file_macro,pch_defines,locale,system_headers"


def default_jobs() -> int:
    try:
        return multiprocessing.cpu_count()
    except Exception:
        return 4


def run(cmd, *, cwd=None, env=None, log_fh=None, check=True, verbose=False):
    pretty = " ".join(shlex.quote(str(c)) for c in cmd)
    header = f"\n$ (cwd={cwd}) {pretty}\n"
    if log_fh:
        log_fh.write(header)
        log_fh.flush()
    if verbose:
        sys.stderr.write(header)

    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    assert proc.stdout is not None
    for line in proc.stdout:
        if log_fh:
            log_fh.write(line)
        if verbose:
            sys.stderr.write(line)
    rc = proc.wait()
    if log_fh:
        log_fh.flush()
    if check and rc != 0:
        raise subprocess.CalledProcessError(rc, cmd)
    return rc


def git(args, *, cwd, log_fh=None, verbose=False, check=True):
    return run(["git", *args], cwd=cwd, log_fh=log_fh, verbose=verbose, check=check)


def git_capture(args, *, cwd) -> str:
    return subprocess.check_output(["git", *args], cwd=str(cwd), text=True).strip()


def ref_exists(repo: Path, ref: str) -> bool:
    rc = subprocess.run(
        ["git", "rev-parse", "--verify", f"{ref}^{{commit}}"],
        cwd=str(repo),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ).returncode
    return rc == 0


GROUP_RE = re.compile(r"^(\d+)\.(\d+)")


def normalise_group(version: str) -> str:
    """'8.6.0', '8.6.0-dev', '8.6-dev', '8.6' -> '8.6'."""
    v = version.strip()
    m = GROUP_RE.match(v)
    if not m:
        raise ValueError(f"not a major.minor version: {version!r}")
    return f"{m.group(1)}.{m.group(2)}"


def group_members(records_dir: Path, group: str) -> list[dict]:
    members = []
    for p in sorted(records_dir.glob("*.json")):
        r = json.loads(p.read_text())
        v = r.get("php_version") or ""
        m = GROUP_RE.match(v)
        if m and f"{m.group(1)}.{m.group(2)}" == group:
            members.append(r)
    return members


def all_groups(records_dir: Path) -> list[str]:
    seen = set()
    for p in sorted(records_dir.glob("*.json")):
        try:
            r = json.loads(p.read_text())
        except Exception:
            continue
        v = r.get("php_version") or ""
        m = GROUP_RE.match(v)
        if m:
            seen.add(f"{m.group(1)}.{m.group(2)}")
    # Sort newest-numbered first so recent branches build first.
    def key(g):
        a, b = g.split(".")
        return (int(a), int(b))
    return sorted(seen, key=key, reverse=True)


def earliest_created(members: list[dict]) -> tuple[str, str]:
    dated = [(r["created"], r["id"]) for r in members if r.get("created")]
    if not dated:
        raise RuntimeError("no records in group have a 'created' date")
    return min(dated)


def latest_commit_before(repo: Path, branch: str, before: str) -> str | None:
    if not ref_exists(repo, branch):
        return None
    out = subprocess.run(
        ["git", "log", f"--before={before}", "-1", "--format=%H", branch],
        cwd=str(repo), capture_output=True, text=True,
    )
    return out.stdout.strip() or None


def resolve_ref_for_group(repo: Path, group: str, records_dir: Path) -> tuple[str, str, str]:
    members = group_members(records_dir, group)
    if not members:
        raise RuntimeError(f"no records found for group {group!r}")
    created, earliest_id = earliest_created(members)
    release_branch = f"origin/PHP-{group}"
    for branch in (release_branch, "origin/master"):
        commit = latest_commit_before(repo, branch, created)
        if commit:
            return commit, branch, earliest_id
    raise RuntimeError(
        f"no commit found before {created} on {release_branch} or origin/master"
    )


def fetch_upstream(repo: Path, log_fh, verbose: bool):
    git(["fetch", "--tags", "--prune", "origin"], cwd=repo, log_fh=log_fh, verbose=verbose)


def existing_worktrees(repo: Path) -> set[str]:
    out = subprocess.check_output(
        ["git", "worktree", "list", "--porcelain"], cwd=str(repo), text=True
    )
    return {line.split(" ", 1)[1] for line in out.splitlines() if line.startswith("worktree ")}


def ensure_worktree(repo: Path, worktree: Path, target_sha: str, log_fh, verbose: bool, *, force_clean: bool):
    """Create the worktree or move it to `target_sha`.

    When the worktree already exists, we only `git checkout --detach` to the
    new commit - build artifacts (.o files, generated configure, Makefile)
    are untracked so git leaves them in place, and `make` can then rebuild
    only what changed. With force_clean=True we wipe first (needed only when
    a prior build left the tree in a wedged state).
    """
    worktree.parent.mkdir(parents=True, exist_ok=True)
    wt_str = str(worktree.resolve()) if worktree.exists() else str(worktree)
    if wt_str in existing_worktrees(repo):
        if force_clean:
            git(["-C", str(worktree), "reset", "--hard"], cwd=repo, log_fh=log_fh, verbose=verbose)
            git(["-C", str(worktree), "clean", "-fdx"], cwd=repo, log_fh=log_fh, verbose=verbose)
        try:
            head = git_capture(["-C", str(worktree), "rev-parse", "HEAD"], cwd=repo)
        except subprocess.CalledProcessError:
            head = ""
        if head != target_sha:
            git(["-C", str(worktree), "checkout", "--detach", target_sha],
                cwd=repo, log_fh=log_fh, verbose=verbose)
    else:
        if worktree.exists():
            shutil.rmtree(worktree)
        git(["worktree", "add", "--detach", str(worktree), target_sha],
            cwd=repo, log_fh=log_fh, verbose=verbose)


def configure_flags(variant: str, prefix: Path) -> list[str]:
    base = ASAN_CONFIGURE_FLAGS if variant == "asan" else RELEASE_CONFIGURE_FLAGS
    return [f"--prefix={prefix}", *base]


def has_ccache() -> bool:
    return shutil.which("ccache") is not None


def ccache_env(cache_dir: Path, basedir: Path) -> dict:
    cache_dir.mkdir(parents=True, exist_ok=True)
    return {
        "CC": "ccache gcc",
        "CXX": "ccache g++",
        "CCACHE_DIR": str(cache_dir),
        # Rewrite absolute paths under basedir to relative ones so a .c file
        # cached while compiling in builds/8.6/asan/src/ hits when the same
        # file is next compiled under builds/8.5/release/src/.
        "CCACHE_BASEDIR": str(basedir),
        "CCACHE_SLOPPINESS": CCACHE_SLOPPINESS,
        "CCACHE_COMPILERCHECK": "content",
        "CCACHE_MAXSIZE": "20G",
    }


def mtime(p: Path) -> float:
    try:
        return p.stat().st_mtime
    except OSError:
        return 0.0


def needs_buildconf(worktree: Path) -> bool:
    cfg = worktree / "configure"
    cfg_ac = worktree / "configure.ac"
    if not cfg.exists():
        return True
    if cfg_ac.exists() and cfg_ac.stat().st_mtime > cfg.stat().st_mtime:
        return True
    return False


def needs_configure(worktree: Path) -> bool:
    makefile = worktree / "Makefile"
    config_status = worktree / "config.status"
    cfg = worktree / "configure"
    if not makefile.exists() or not config_status.exists():
        return True
    if cfg.exists() and cfg.stat().st_mtime > makefile.stat().st_mtime:
        return True
    return False


def load_state(state_path: Path) -> dict:
    if not state_path.exists():
        return {}
    try:
        return json.loads(state_path.read_text())
    except (json.JSONDecodeError, OSError):
        return {}


def save_state(state_path: Path, state: dict):
    state_path.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n")


def build_variant(
    repo: Path,
    group: str,
    target_sha: str,
    variant: str,
    builds_root: Path,
    jobs: int,
    verbose: bool,
    *,
    force_clean: bool,
    force_rebuild: bool,
    use_ccache: bool,
) -> Path:
    dest = builds_root / group / variant
    worktree = dest / "src"
    install = dest / "install"
    log_path = dest / "build.log"
    state_path = dest / "state.json"
    dest.mkdir(parents=True, exist_ok=True)
    install.mkdir(parents=True, exist_ok=True)

    php_cli = worktree / "sapi" / "cli" / "php"

    state = load_state(state_path)
    if (
        not force_rebuild
        and not force_clean
        and php_cli.exists()
        and state.get("ref") == target_sha
        and state.get("ok")
    ):
        print(f"[skip] {group}/{variant}: up to date at {target_sha[:12]}")
        return php_cli

    with open(log_path, "a", encoding="utf-8") as log_fh:
        log_fh.write(
            f"\n===== {time.strftime('%Y-%m-%d %H:%M:%S')}  "
            f"group={group}  variant={variant}  ref={target_sha} =====\n"
        )

        ensure_worktree(repo, worktree, target_sha, log_fh, verbose, force_clean=force_clean)

        env = os.environ.copy()
        if use_ccache:
            env.update(ccache_env(builds_root / ".ccache", builds_root.parent))
            log_fh.write(f"[ccache] CCACHE_DIR={env['CCACHE_DIR']} BASEDIR={env['CCACHE_BASEDIR']}\n")
        else:
            log_fh.write("[ccache] not available; building without compiler cache\n")

        if force_clean or needs_buildconf(worktree):
            run(["./buildconf", "--force"], cwd=worktree, log_fh=log_fh, verbose=verbose)
        else:
            log_fh.write("[skip] buildconf (configure up to date)\n")

        if force_clean or needs_configure(worktree):
            flags = configure_flags(variant, install)
            run(["./configure", *flags], cwd=worktree, env=env, log_fh=log_fh, verbose=verbose)
        else:
            log_fh.write("[skip] configure (Makefile up to date)\n")

        run(["make", f"-j{jobs}"], cwd=worktree, env=env, log_fh=log_fh, verbose=verbose)

        if not php_cli.exists():
            raise RuntimeError(f"build finished but {php_cli} missing")

        try:
            out = subprocess.check_output([str(php_cli), "-v"], text=True, stderr=subprocess.STDOUT, timeout=30)
            log_fh.write("\n$ php -v\n" + out)
        except Exception as e:
            log_fh.write(f"\nsmoke test failed: {e}\n")

        if use_ccache:
            try:
                stats = subprocess.check_output(["ccache", "-s"], env=env, text=True, timeout=10)
                log_fh.write("\n$ ccache -s\n" + stats)
            except Exception:
                pass

    save_state(state_path, {
        "ref": target_sha,
        "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "ok": True,
    })
    print(f"[ok] {group}/{variant}: {worktree}/sapi/cli/php")
    return php_cli


def parse_args():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("versions", nargs="*", help="PHP versions/groups (e.g. 8.6 8.5 8.4). Omit with --all.")
    p.add_argument("--all", action="store_true", help="build every group present in records/")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--release-only", action="store_true")
    g.add_argument("--asan-only", action="store_true")
    p.add_argument("--jobs", type=int, default=default_jobs())
    p.add_argument("--repo", type=Path, default=DEFAULT_REPO)
    p.add_argument("--builds-root", type=Path, default=DEFAULT_BUILDS_ROOT)
    p.add_argument("--records-dir", type=Path, default=DEFAULT_RECORDS_DIR)
    p.add_argument(
        "--ref",
        help="build this exact git commit/ref instead of auto-selecting one per "
        "group from record dates. Use --out to name the destination.",
    )
    p.add_argument(
        "--out",
        help="builds/ subdirectory to write to (default: the X.Y group, or "
        "'ref-<sha>' with --ref). Lets a one-off --ref build live beside the "
        "group's own build instead of overwriting it.",
    )
    p.add_argument("--clean", action="store_true", help="wipe variant worktree before building")
    p.add_argument("--force", action="store_true", help="rebuild even if state.json says up-to-date")
    p.add_argument("--no-ccache", action="store_true", help="disable ccache even if installed")
    p.add_argument("--verbose", action="store_true", help="tee build output to stderr")
    p.add_argument("--skip-fetch", action="store_true")
    return p.parse_args()


def main():
    args = parse_args()
    repo = args.repo.resolve()
    if not (repo / ".git").exists():
        print(f"error: {repo} is not a git repo", file=sys.stderr)
        sys.exit(1)

    if args.all and args.versions:
        print("error: pass versions OR --all, not both", file=sys.stderr)
        sys.exit(2)

    records_dir = args.records_dir.resolve()
    if args.ref:
        if args.all:
            print("error: --ref builds one commit; don't combine it with --all", file=sys.stderr)
            sys.exit(2)
        groups = []  # --ref drives the plan directly, below.
    elif args.all:
        groups = all_groups(records_dir)
        if not groups:
            print(f"error: no records with php_version under {records_dir}", file=sys.stderr)
            sys.exit(1)
    elif args.versions:
        groups = []
        for v in args.versions:
            g = normalise_group(v)
            if g not in groups:
                groups.append(g)
    else:
        print("error: provide at least one version, or pass --all", file=sys.stderr)
        sys.exit(2)

    if args.asan_only:
        variants = ["asan"]
    elif args.release_only:
        variants = ["release"]
    else:
        variants = ["release", "asan"]

    builds_root = args.builds_root.resolve()
    builds_root.mkdir(parents=True, exist_ok=True)

    use_ccache = (not args.no_ccache) and has_ccache()
    if use_ccache:
        print(f"[ccache] enabled; cache at {builds_root / '.ccache'}")
    else:
        why = "disabled by --no-ccache" if args.no_ccache else "ccache not found on PATH"
        print(f"[ccache] {why}; builds will be uncached")

    fetch_log = builds_root / "fetch.log"
    if not args.skip_fetch:
        with open(fetch_log, "a", encoding="utf-8") as fh:
            fetch_upstream(repo, fh, args.verbose)

    # Resolve all refs up front so we fail fast on bad data and so the
    # summary at the top shows exactly what we're going to do.
    # Plan rows are (label, target_sha, branch, earliest_id); `label` is the
    # builds/ subdirectory to write to.
    plan: list[tuple[str, str, str, str]] = []
    if args.ref:
        try:
            target_sha = git_capture(["rev-parse", f"{args.ref}^{{commit}}"], cwd=repo)
        except Exception as e:
            print(f"error: cannot resolve --ref {args.ref!r}: {e}", file=sys.stderr)
            sys.exit(1)
        label = args.out or f"ref-{target_sha[:12]}"
        plan.append((label, target_sha, f"explicit --ref {args.ref}", "-"))
    else:
        for group in groups:
            label = args.out or group
            try:
                commit, branch, earliest_id = resolve_ref_for_group(repo, group, records_dir)
                target_sha = git_capture(["rev-parse", f"{commit}^{{commit}}"], cwd=repo)
            except Exception as e:
                print(f"[skip] group {group}: {e}", file=sys.stderr)
                continue
            plan.append((label, target_sha, branch, earliest_id))

    if not plan:
        print("error: nothing to build", file=sys.stderr)
        sys.exit(1)

    if args.clean:
        for label, _sha, _branch, _eid in plan:
            for v in variants:
                d = builds_root / label / v
                if d.exists():
                    shutil.rmtree(d)

    print("\nbuild plan:")
    for label, sha, branch, eid in plan:
        print(f"  {label:14s}  {sha[:12]}  on {branch}  (earliest entry {eid})")

    results: list[tuple[str, str, bool, float]] = []
    for group, target_sha, _branch, _eid in plan:
        for v in variants:
            t0 = time.time()
            print(f"\n==> building {group} ({v})")
            try:
                build_variant(
                    repo, group, target_sha, v, builds_root, args.jobs, args.verbose,
                    force_clean=args.clean, force_rebuild=args.force, use_ccache=use_ccache,
                )
                results.append((group, v, True, time.time() - t0))
                print(f"    done in {time.time() - t0:.0f}s")
            except Exception as e:
                results.append((group, v, False, time.time() - t0))
                print(f"    FAILED after {time.time() - t0:.0f}s: {e}", file=sys.stderr)

    print("\nsummary:")
    for group, v, ok, secs in results:
        php = builds_root / group / v / "src" / "sapi" / "cli" / "php"
        mark = "ok" if ok and php.exists() else ("FAIL" if not ok else "MISSING")
        print(f"  {group:5s} {v:7s}  {mark:7s}  {secs:>5.0f}s  {php}")

    if any(not ok for _, _, ok, _ in results):
        sys.exit(1)


if __name__ == "__main__":
    main()
