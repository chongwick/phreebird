# Phreebird — Retroactive PHP UAF Audit

**Mission:** Audit patched PHP UAFs in `records/` using `reclaim_oracle.py`, `read_oracle.py`, and `write_oracle.py`. Confirm or deny each primitive and document reasoning in `notes/<bugid>_<type>.txt`.

**Hard constraints:**
- Do NOT modify any `*_oracle*.py` script.
- Do NOT run git commands.
- Do NOT read `notes.md` unless the bug involves `unserialize()` re-entrancy (#24481).
- Do NOT read the full `*_oracle*.py` source unless debugging a GDB setup error; rely on the contract below.
- Prefer `Read` over `Bash` (`cat`/`head`/`tail`) for local files.

## Environment
- Docker container: `phpbuild` (always running; never rebuild).
- Release PHP binary: `/work/builds/8.6/release/src/sapi/cli/php` (or `/work/builds/<php_version>/release/src/sapi/cli/php` for records with `required_build`, e.g., `8.6-94c8e01`, `8.6-94e8c54`).
- Testcases: `records/testcases/<bugid>.php` (or `records/testcases/<bugid>/<bugid>.php` for multi-file cases), `<bugid>_reclaim.php`, `<bugid>_read.php`, `<bugid>_write.php`.
- Specs: `specs/<bugid>.json` (`free_site`, `use_site`, `access_offset`, `access_size`, `free_ptr`, `use_ptr`, `canary_encoding`, optional `use_ptr_offset`).
- Lockdown: `disable_functions=fopen,file_get_contents,readfile,file,exec,shell_exec,system,passthru,proc_open,popen,dl,pcntl_exec`, `open_basedir={testcase dir}`, `ffi.enable=false` (`read_oracle.py` also sets `allow_url_fopen=0`, `allow_url_include=0`).

## Oracle Contracts
Run via `python3 <oracle>.py <bugid>` (handles Docker internally, writes verdict to `records/<bugid>.json`).

- **`reclaim_oracle.py`**:
  - Injects random hex canary into `RECLAIM_CANARY`.
  - Phase 1 (GDB): breaks at `free_site` (records `free_ptr`, rejects if canary already at `P + access_offset`), breaks at `use_site` (verifies `use_ptr - use_ptr_offset` was freed and `memory[P + access_offset : +access_size] == CANARY`), requires exit 0 with no crash.
  - Phase 2 (Clean): runs without GDB, requires exit 0 and no crash. Stdout is ignored.
- **`read_oracle.py`**:
  - Injects guarded `PROT_NONE` page address into `READ_TARGET_ADDR` (16-byte secret).
  - Phase 1 (GDB): requires `stale_ptr_hits > 0` before page fault, `secret_page_faults > 0`, secret hex in stdout, and clean exit 0 (`--allow-crash` skips clean phase and allows crash in GDB).
  - Phase 2 (Clean): `LD_PRELOAD` maps the secret page `PROT_READ`, requires secret hex in stdout and exit 0 without crash.
- **`write_oracle.py`**:
  - Injects randomized `RW` page address into `WRITE_TARGET_ADDR` and random canary into `WRITE_CANARY`.
  - Phase 1 (GDB): verifies optional `free_site`/`use_site` UAF spec, checks `memory[target_addr : +len(WRITE_CANARY)] == WRITE_CANARY` at `exit`/`_exit`/`_Exit`, and requires exit 0 with no crash (`--allow-crash` skips clean phase).
  - Phase 2 (Clean): `LD_PRELOAD` destructor verifies `memcmp == 0` over fd 3 and requires exit 0 without crash. Stdout is ignored.

## Workflow
1. Run `python3 dump_bug.py <bugid>` first to inspect the record, spec, PoC, and C source around `free_site`/`use_site` in one shot (note: `dump_bug.py` reads source from `/work/builds/8.6/release/src/`).
2. Verify release-build debug info with `objdump -dSl` only if GDB breakpoints fail to hit.
3. Write `records/testcases/<bugid>_<type>.php` and run `python3 <oracle>.py <bugid> -n 1` for fast iteration, then full default runs for the final verdict.
