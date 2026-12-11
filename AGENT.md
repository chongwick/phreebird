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

## PHP Zval/Zend Internals Quick Reference
- `IS_UNDEF=0, IS_NULL=1, IS_FALSE=2, IS_TRUE=3, IS_LONG=4, IS_DOUBLE=5, IS_STRING=6, IS_ARRAY=7, IS_OBJECT=8, IS_RESOURCE=9, IS_REFERENCE=10`
- `IS_TYPE_REFCOUNTED = (1<<0) = 0x01`, `IS_TYPE_COLLECTABLE = (1<<1) = 0x02`. Z_TYPE_FLAGS_SHIFT = 8.
- `IS_REFERENCE_EX = 0x030A` (type=0x0A | REFCOUNTED<<8 | COLLECTABLE<<8). `IS_STRING_EX = 0x0106`.
- `zend_string` layout: `gc(8) + h(8) + len(8) + val[1]` → val starts at offset 24 from the string pointer.
- `zval` layout: `value(8) + u1(4) + u2(4)` = 16 bytes. `u1.v.type` at byte 8, `u1.v.type_flags` at byte 9.
- `Bucket` layout: `val(zval, 16) + h(8) + key(8)` = 32 bytes. In arData, Bucket[k].val is at `arData + k*32`.
- `ZVAL_COPY_DEREF` (used by FETCH_DIM_R) copies a zval AND does GC_ADDREF on refcounted types. `ZVAL_DEREF` (used by ASSIGN_DIM on local refs) follows IS_REFERENCE in-place WITHOUT GC_ADDREF.
- `GC_ADDREF(ptr)` increments `*(uint32_t*)(ptr)` by 1 (the gc.refcount field at offset 0).

## R: vs r: Handler Rules
- `R:N` (uppercase): works for ANY type. If non-IS_REFERENCE at the entry: wraps with `ZVAL_NEW_REF`, then `ZVAL_COPY`. If IS_REFERENCE: skips wrap, just `ZVAL_COPY`.
- `r:N` (lowercase): ONLY works for `IS_OBJECT`. Explicitly checks `Z_TYPE_P(rval_ref) != IS_OBJECT` and returns 0 (failure) otherwise. Do NOT use `r:` for non-object sprays.
- `var_push` rule (line 891): ALL tokens except uppercase `R:` get var_pushed. `r:` does get var_pushed.

## Spray Cookbook (bin-320 arData reclamation)

**Freed allocation sizing (nTableSize=8 mixed HashTable):**
HT_HASH_SIZE=64 + HT_DATA_SIZE=256 = 320 bytes → Zend MM bin #16.
Spray: `str_repeat("\x00", 295)` → `_ZSTR_STRUCT_SIZE(295)` = 24+295+1 = 320. Exact match.

**Spray string content layout (for Bucket[0].val at allocation+64):**
`content[40..47]` = 8-byte pointer (the zval value field).
`content[48]` = type byte. `content[49]` = type_flags byte.
Bytes 0-1 are uniqued per string for heap diversity; bytes 2-39 and 50+ are zero.

**R: values for freed arData entries (5 entries per X destructor):**
`[259, 264, 269, 274, 279, 284, 289, 294]` — every 5th entry starting at 259.

**Circular reference leak (prevents efree on oracle pages during shutdown):**
```php
gc_disable();
$GLOBALS['_ca'] = [];
$GLOBALS['_cb'] = [&$GLOBALS['_ca']];
$GLOBALS['_ca'][] = &$GLOBALS['_cb'];
// Store results: $GLOBALS['_ca'][] = $result;
```

## Reclaim Primitive Pattern
Straightforward: spray `RECLAIM_CANARY` hex-decoded bytes into `content[40..47]` (the access_offset within the Bucket). The oracle checks the canary at `P + access_offset`. See `20518_reclaim.php`.

## Read Primitive Pattern
Spray **non-refcounted IS_STRING** (type_flags=0) with `str = READ_TARGET_ADDR - 16`:
- `str->len = target[0..7]` (first 8 secret bytes, as uint64 length)
- `str->val = target[8..15]` (last 8 secret bytes, as string content)
- type_flags=0 avoids GC_ADDREF writes to the PROT_NONE target page (which would SIGSEGV).
- Reconstruct: `echo bin2hex(pack("P", strlen($val)) . substr($val, 0, 8));`

See `20518_read.php`. Use `register_shutdown_function(function(){ exit(0); });` to ensure clean exit.

## Write Primitive Pattern (3-phase)

**CRITICAL — oracle sentinel awareness:** The write oracle pre-fills `target[0..canary_len-1]` with random SENTINEL bytes (not zeros). The script must overwrite the sentinel with the canary. The zero area on the page is BEFORE the sentinel (at target-24, target-16, target-8).

**CRITICAL — never follow IS_REFERENCE into sentinel memory:** If you spray IS_REFERENCE ref=target-N and then access `$result[0]`, PHP follows the reference and interprets `ref->val` (at ref+8) as a zval. If those bytes overlap with the sentinel (random data), the random type byte may be refcounted → PHP does GC_ADDREF on a garbage pointer → SIGSEGV. Fix: store `$result` without accessing `$result[0]`.

**Phase 0 — set zend_string len (target-8):**
Spray IS_REFERENCE ref=target-8 (type=0x0A, type_flags=0x03). Each R: hit does `GC_ADDREF(target-8)`, incrementing the uint32 len field. Run ~10 rounds to get len >= canary_len. Do NOT access `$result[0]`.

**Phase 1 — set zend_string refcount to 1 (target-24):**
Spray IS_REFERENCE ref=target-24. Use ONE R: value per attempt. If hit: refcount goes from 0 to 1. Do NOT access `$result[0]`.

**Phase 2 — in-place string character write:**
Re-spray IS_STRING str=target-24 (type=0x06, type_flags=0x01). Use the SAME R: value as Phase 1. After R: creates zend_reference Q wrapping the IS_STRING:
```php
$ref = &$result[0];            // aliases IS_REFERENCE ref=Q; no GC_ADDREF on str
if (!is_string($ref)) continue; // type check via ZVAL_DEREF, no GC_ADDREF on str
for ($i = 0; $i < $canary_len; $i++) {
    @($ref[$i] = $canary[$i]); // ASSIGN_DIM uses ZVAL_DEREF, not ZVAL_COPY_DEREF
}
```
ASSIGN_DIM on a local reference dereferences in-place (no extra GC_ADDREF on the string). `Z_REFCOUNT == 1` → in-place path → `str->val[$i] = canary[$i]` → writes to `target[$i]`.

**Phase 1 and 2 must use the same R: value.** The same arData entry is reclaimed by both sprays. If Phase 1 misses (refcount stays 0), Phase 2 also misses (not IS_STRING) → loop tries the next R: value. This prevents refcount accumulation from multiple Phase 1 hits.

**WRITE_CANARY format:** The oracle sets `WRITE_CANARY` to `canary.hex()` (hex-encoded). Decode with `hex2bin(getenv('WRITE_CANARY'))`.

**String extend hazard:** If len < offset during character write, PHP calls `zend_string_extend`. If the new aligned size differs, PHP calls `erealloc(str)` on the oracle's mmap'd page → crash. Always ensure Phase 0 sets len >= canary_len BEFORE Phase 2.

See `20518_write.php` and `notes/20518_write.txt`.
