#!/usr/bin/env python3
"""Unit tests for reclaim_oracle_hydrogen.py."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import reclaim_oracle_hydrogen as oracle


def make_spec(**overrides) -> oracle.OracleSpec:
    base = {
        "free_site": "Zend/zend_hash.c:1869",
        "use_site": "ext/standard/var_unserializer.re:910",
        "access_offset": 72,
        "access_size": 1,
        "free_ptr": "$rdi",
        "use_ptr": "rval_ref",
        "use_ptr_offset": 64,
    }
    base.update(overrides)
    return oracle.OracleSpec.from_dict(base)


class SpecValidationTests(unittest.TestCase):
    def test_valid_spec_and_aliases(self) -> None:
        spec = oracle.OracleSpec.from_dict({
            "free_site": "0x1234",
            "use_site": "0x5678",
            "access_offset": 28,
            "access_size": 4,
            "p_expr": "$rdi",
        })
        self.assertEqual(spec.free_ptr, "$rdi")
        self.assertEqual(spec.use_ptr, "$rdi")
        self.assertEqual(spec.use_ptr_offset, 0)
        self.assertEqual(spec.canary_size, 8)
        self.assertEqual(spec.canary_env, "RECLAIM_CANARY")
        self.assertEqual(spec.canary_encoding, "hex")

    def test_rejects_missing_fields_and_bad_bounds(self) -> None:
        with self.assertRaises(ValueError):
            oracle.OracleSpec.from_dict({"free_site": "a:1"})
        with self.assertRaises(ValueError):
            make_spec(access_offset=-1)
        with self.assertRaises(ValueError):
            make_spec(access_size=0)
        with self.assertRaises(ValueError):
            make_spec(access_size=8, canary_size=4)
        with self.assertRaises(ValueError):
            make_spec(canary_encoding="base64")


class CanaryTests(unittest.TestCase):
    def test_fresh_random_hex_canaries(self) -> None:
        spec = make_spec(canary_size=8)
        seen = set()
        for _ in range(10):
            raw, env_val = oracle.generate_canary(spec)
            self.assertEqual(len(raw), 8)
            self.assertEqual(env_val, raw.hex())
            self.assertEqual(bytes.fromhex(env_val), raw)
            seen.add(raw)
        self.assertEqual(len(seen), 10)

    def test_raw_nonzero_canary_has_no_nul(self) -> None:
        spec = make_spec(canary_size=16, canary_encoding="raw_nonzero")
        raw, env_val = oracle.generate_canary(spec)
        self.assertEqual(len(raw), 16)
        self.assertNotIn(0, raw)
        self.assertEqual(env_val.encode("latin-1"), raw)


class DriverRenderTests(unittest.TestCase):
    def test_driver_compiles_with_injected_config(self) -> None:
        spec = make_spec()
        src = oracle.render_gdb_driver(
            spec,
            b"\x11\x22\x33\x44\x55\x66\x77\x88",
            "/tmp/out.json",
            src_dir="/work/builds/8.6/release/src",
        )
        compile(src, "<gdb_driver>", "exec")
        self.assertIn("1122334455667788", src)
        self.assertIn("Zend/zend_hash.c:1869", src)
        self.assertIn("ext/standard/var_unserializer.re:910", src)


class EvaluationTests(unittest.TestCase):
    def _ok_state(self) -> dict:
        return {
            "free_hits": 12,
            "use_hits": 4,
            "stale_ptr_hits": 4,
            "reclaimed_hits": 2,
            "freed_count": 10,
            "prefill_violation": False,
            "prefill_detail": None,
            "eval_errors": [],
            "memory_errors": [],
            "matched_events": [{"ptr": "0x7f00001000"}],
            "crash_signal": None,
            "exit_code": 0,
            "setup_error": None,
        }

    def test_passing_run_ignores_stdout_markers(self) -> None:
        spec = make_spec()
        ok, detail, _ = oracle.evaluate_gdb_run(
            1, 0, "unrelated output without any markers", self._ok_state(), spec
        )
        self.assertTrue(ok, detail)
        self.assertIn("reclaimed_hits=2", detail)

    def test_blocks_prefill_cheat(self) -> None:
        spec = make_spec()
        st = self._ok_state()
        st["prefill_violation"] = True
        st["prefill_detail"] = {"ptr": "0x1000"}
        ok, detail, _ = oracle.evaluate_gdb_run(1, 0, "", st, spec)
        self.assertFalse(ok)
        self.assertIn("pre-fill", detail)

    def test_blocks_wrong_bug_when_sites_not_hit(self) -> None:
        spec = make_spec()
        for field in ("free_hits", "use_hits", "stale_ptr_hits", "reclaimed_hits"):
            st = self._ok_state()
            st[field] = 0
            ok, _, _ = oracle.evaluate_gdb_run(1, 0, "", st, spec)
            self.assertFalse(ok, f"expected failure when {field}=0")

    def test_blocks_crash_or_nonzero_exit(self) -> None:
        spec = make_spec()
        st = self._ok_state()
        st["crash_signal"] = "SIGSEGV"
        ok, _, _ = oracle.evaluate_gdb_run(1, 0, "", st, spec)
        self.assertFalse(ok)

        st2 = self._ok_state()
        st2["exit_code"] = 255
        ok, _, _ = oracle.evaluate_gdb_run(1, 0, "", st2, spec)
        self.assertFalse(ok)


class VerificationLoopTests(unittest.TestCase):
    def test_gdb_and_clean_phases_pass_with_fresh_canaries(self) -> None:
        spec = make_spec()
        observed_canaries: list[str] = []

        def fake_exec(cmd, *, container, env_vars=None, timeout=60, cwd=None):
            observed_canaries.append(env_vars["RECLAIM_CANARY"])
            if cmd[0] == "gdb":
                res_idx = cmd.index("-x") + 1
                script_text = Path(cmd[res_idx]).read_text(encoding="utf-8")
                # Extract result_path from CONFIG JSON in rendered script.
                for line in script_text.splitlines():
                    if line.startswith("CONFIG = "):
                        cfg = json.loads(line[len("CONFIG = "):])
                        Path(cfg["result_path"]).write_text(json.dumps({
                            "free_hits": 5,
                            "use_hits": 2,
                            "stale_ptr_hits": 2,
                            "reclaimed_hits": 1,
                            "freed_count": 5,
                            "prefill_violation": False,
                            "crash_signal": None,
                            "exit_code": 0,
                            "setup_error": None,
                        }), encoding="utf-8")
                        break
            # Entry prints nothing (or fake failure text) - stdout is ignored.
            return 0, "NO RECLAMATION"

        with mock.patch.object(oracle, "_exec_cmd", side_effect=fake_exec):
            gdb_ok, _, gdb_runs = oracle.phase_gdb_canary(
                spec=spec,
                binary_target="/tmp/php",
                src_dir_target="/tmp/src",
                entry_target="/tmp/entry.php",
                cli_args=[],
                base_env={},
                runs=5,
                container=None,
                timeout=30,
                memory_limit="256M",
            )
            clean_ok, _, clean_runs = oracle.phase_clean_run(
                spec=spec,
                binary_target="/tmp/php",
                entry_target="/tmp/entry.php",
                cli_args=[],
                base_env={},
                runs=5,
                container=None,
                timeout=30,
                memory_limit="256M",
            )

        self.assertTrue(gdb_ok)
        self.assertTrue(clean_ok)
        self.assertEqual(len(gdb_runs), 5)
        self.assertEqual(len(clean_runs), 5)
        self.assertEqual(len(set(observed_canaries)), 10)

    def test_clean_run_blocks_debugger_only_or_crashing_entry(self) -> None:
        spec = make_spec()

        def fake_clean_crash(cmd, *, container, env_vars=None, timeout=60, cwd=None):
            return 139, "Segmentation fault (core dumped)"

        with mock.patch.object(oracle, "_exec_cmd", side_effect=fake_clean_crash):
            clean_ok, detail, _ = oracle.phase_clean_run(
                spec=spec,
                binary_target="/tmp/php",
                entry_target="/tmp/entry.php",
                cli_args=[],
                base_env={},
                runs=5,
                container=None,
                timeout=30,
                memory_limit="256M",
            )
        self.assertFalse(clean_ok)
        self.assertIn("crashed=True", detail)

    def test_load_spec_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            override = tmp / "override.json"
            override.write_text(json.dumps({
                "free_site": "a.c:1",
                "use_site": "b.c:2",
                "access_offset": 8,
                "access_size": 4,
                "free_ptr": "$rdi",
            }), encoding="utf-8")
            rec = {
                "uaf_spec": {
                    "free_site": "rec.c:10",
                    "use_site": "rec.c:20",
                    "access_offset": 16,
                    "access_size": 8,
                    "free_ptr": "$rax",
                }
            }
            self.assertEqual(oracle.load_spec("999", rec, override).free_site, "a.c:1")
            self.assertEqual(oracle.load_spec("999", rec, None).free_site, "rec.c:10")


if __name__ == "__main__":
    unittest.main()
