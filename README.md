# Phreebird

A pipeline for retroactively auditing patched PHP use-after-free (UAF) bugs. It
builds the vulnerable PHP, turns bug reports into reproducible records, derives
exploitation specs, drives an agent to prove exploit primitives, and scores the
results by severity.

## Pipeline

### 1. `build_php.py` — build PHP with the right configuration

Builds PHP from source for one or more version groups, in both **release** and
**ASAN** variants, at a commit chosen to predate each group's earliest bug (so
every UAF in the group is still unpatched and reproducers actually fire). Each
(group, variant) gets its own git worktree off a shared `php-src` clone; builds
are incremental and cached with `ccache` when available. The ASAN variant is
configured with address/undefined sanitizers, opcache, debug, FPM, litespeed,
phpdbg, and ZTS so the sanitizer reports needed downstream are produced.

```sh
python3 build_php.py 8.6 8.5          # build specific version groups
python3 build_php.py --all            # build every group present in records/
# options: --release-only / --asan-only, --jobs N, --clean, --force, --no-ccache
```

Install `ccache` (`apt-get install -y ccache`) for faster incremental rebuilds.

### 2. `build_records.py` — parse downloaded issues into records

Run this **after downloading the bug reports** into `corpus/issues/`. It parses
each GitHub-style markdown report into `records/<id>.json`, extracting the issue
id, the primary `.php` testcase (plus alternative PoCs and companion data/include
files when present), and the affected PHP version.

```sh
python3 build_records.py
```

### 3. `generate_specs.py` — derive exploitation specs

Run this **after building records** (and after reproducers have populated each
record's ASan output). It reads each record's `heap-use-after-free` sanitizer
report, resolves the free and use sites in `php-src`, extracts candidate
`free_ptr`/`use_ptr` C expressions, and writes `specs/<id>.json` for the oracles.

```sh
python3 generate_specs.py [<id> ...] [--overwrite] [--dry-run]
```

### 4. `worker.py` — drive the agent against an oracle

Prompt the agent with the **desired oracle**, the **issue number**, and an
instruction to **read `AGENT.md`**. `worker.py` sends that prompt to Claude via
the Claude Agent SDK and returns the answer.

```sh
export ANTHROPIC_API_KEY=...
python3 worker.py "Prove the reclaim primitive for issue 22062. Read AGENT.md first."
```

The three oracles are **progressive** — each proves a strictly stronger
exploitation primitive than the last:

1. **reclaim** (`reclaim_oracle.py`) — the freed allocation can be reclaimed with
   attacker-controlled bytes.
2. **read** (`read_oracle.py`) — the stale pointer yields an out-of-bounds read
   (information disclosure).
3. **write** (`write_oracle.py`) — the stale pointer yields an out-of-bounds write
   (memory corruption).

### 5. `score_records.py` — assign severity scores

Run this **at the end** to assign a severity score and tier to every bug. It
combines the trigger rate with which primitives were proven using a
super-increasing weighted sum (reclaim < read < write) and maps the result to
**Low / Medium / High / Critical**.

```sh
python3 score_records.py [<id> ...] [--json]
```
