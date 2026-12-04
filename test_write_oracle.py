#!/usr/bin/env python3
"""Unit tests for write_oracle.py."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import write_oracle as oracle


def make_uaf_spec(**overrides) -> oracle.UafPinSpec:
    base = {
        "free_site": "spl_dllist.c:796",
        "use_site": "spl_dllist.c:858",
        "free_ptr": "(void *)element",
        "use_ptr": "(void *)*traverse_pointer_ptr",
        "use_ptr_offset": 0,
    }
    base.update(overrides)
    return oracle.UafPinSpec.from_dict(base)


class CanaryAndAddressTests(unittest.TestCase):
    def test_fresh_canaries_sentinels_and_distinct_addrs(self) -> None:
        canaries_seen = set()
        used_addrs: set[int] = set()
        for _ in range(10):
            c = oracle.generate_canary(16)
            s = oracle.generate_sentinel(c)
            self.assertEqual(len(c), 16)
            self.assertEqual(len(s), 16)
            self.assertNotEqual(c, s)
            canaries_seen.add(c)

            hint, intra = oracle.random_addr_plan(16, used_addrs=used_addrs)
            self.assertEqual(hint & 0xFFF, 0)
            self.assertEqual(intra & 0xF, 0)
            addr = hint + intra
            self.assertNotIn(addr, used_addrs)
            used_addrs.add(addr)
        self.assertEqual(len(canaries_seen), 10)
        self.assertEqual(len(used_addrs), 10)

    def test_rejects_invalid_canary_size(self) -> None:
        with self.assertRaises(ValueError):
            oracle.generate_canary(4)
        with self.assertRaises(ValueError):
            oracle.generate_canary(257)


class DriverRenderTests(unittest.TestCase):
    def test_gdb_driver_compiles_with_and_without_uaf_spec(self) -> None:
        canary = bytes(range(16))
        sentinel = bytes(reversed(range(16)))
        src_with_spec = oracle.render_gdb_driver(
            canary=canary,
            sentinel=sentinel,
            addr_env="WRITE_TARGET_ADDR",
            addr_hint=0x100001000000,
            intra_offset=0x40,
            result_path="/tmp/res.json",
            src_dir="/work/builds/8.6/release/src",
            uaf_spec=make_uaf_spec(),
        )
        compile(src_with_spec, "<gdb_write_driver_pinned>", "exec")
        self.assertIn(canary.hex(), src_with_spec)
        self.assertIn("ExitCheckBreakpoint", src_with_spec)
        self.assertIn("spl_dllist.c:796", src_with_spec)

        src_unpinned = oracle.render_gdb_driver(
            canary=canary,
            sentinel=sentinel,
            addr_env="WRITE_TARGET_ADDR",
            addr_hint=0x100002000000,
            intra_offset=0x80,
            result_path="/tmp/res.json",
            src_dir=None,
            uaf_spec=None,
        )
        compile(src_unpinned, "<gdb_write_driver_unpinned>", "exec")
        self.assertIn('"uaf_spec": null', src_unpinned)


class EvaluationTests(unittest.TestCase):
    def _ok_state(self, canary: bytes, addr: str = "0x100001000040") -> dict:
        return {
            "target_addr": addr,
            "uaf_checked": True,
            "free_hits": 2,
            "use_hits": 1,
            "stale_ptr_hits": 1,
            "freed_count": 2,
            "eval_errors": [],
            "exit_checked": True,
            "canary_matched": True,
            "observed_hex": canary.hex(),
            "memory_error": None,
            "crash_signal": None,
            "exit_code": 0,
            "setup_error": None,
        }

    def test_passes_when_canary_matched_before_exit(self) -> None:
        canary = bytes.fromhex("00112233445566778899aabbccddeeff")
        seen: set[int] = set()
        ok, detail, _ = oracle.evaluate_gdb_write_run(
            1, 0, "ignored stdout", self._ok_state(canary),
            canary=canary,
            uaf_spec=make_uaf_spec(),
            seen_addrs=seen,
            require_clean=True,
        )
        self.assertTrue(ok, detail)
        self.assertIn(0x100001000040, seen)

    def test_rejects_unwritten_or_unsampled_target(self) -> None:
        canary = bytes.fromhex("00112233445566778899aabbccddeeff")
        st_mismatch = self._ok_state(canary)
        st_mismatch["canary_matched"] = False
        st_mismatch["observed_hex"] = "ff" * 16
        ok, detail, _ = oracle.evaluate_gdb_write_run(
            1, 0, "", st_mismatch, canary=canary, uaf_spec=None, seen_addrs=set(),
        )
        self.assertFalse(ok)
        self.assertIn("did not match WRITE_CANARY", detail)

        st_unsampled = self._ok_state(canary)
        st_unsampled["exit_checked"] = False
        ok2, detail2, _ = oracle.evaluate_gdb_write_run(
            1, 0, "", st_unsampled, canary=canary, uaf_spec=None, seen_addrs=set(),
        )
        self.assertFalse(ok2)
        self.assertIn("not sampled before exit", detail2)

    def test_rejects_repeated_addr_and_unrelated_uaf(self) -> None:
        canary = bytes.fromhex("00112233445566778899aabbccddeeff")
        ok_rep, detail_rep, _ = oracle.evaluate_gdb_write_run(
            2, 0, "", self._ok_state(canary, "0x100001000040"),
            canary=canary, uaf_spec=None, seen_addrs={0x100001000040},
        )
        self.assertFalse(ok_rep)
        self.assertIn("repeated", detail_rep)

        spec = make_uaf_spec()
        for field in ("free_hits", "use_hits", "stale_ptr_hits"):
            st = self._ok_state(canary)
            st[field] = 0
            ok, _, _ = oracle.evaluate_gdb_write_run(
                1, 0, "", st, canary=canary, uaf_spec=spec, seen_addrs=set(),
            )
            self.assertFalse(ok, f"expected failure when {field}=0")

    def test_clean_requirement_vs_allow_crash(self) -> None:
        canary = bytes.fromhex("00112233445566778899aabbccddeeff")
        st = self._ok_state(canary)
        st["crash_signal"] = "SIGSEGV"
        st["exit_code"] = None

        ok_strict, _, _ = oracle.evaluate_gdb_write_run(
            1, 0, "", st, canary=canary, uaf_spec=None, seen_addrs=set(), require_clean=True,
        )
        self.assertFalse(ok_strict)

        ok_allow, _, _ = oracle.evaluate_gdb_write_run(
            1, 0, "", st, canary=canary, uaf_spec=None, seen_addrs=set(), require_clean=False,
        )
        self.assertTrue(ok_allow)

    def test_clean_verdict_blocks_spoofing_and_mismatch(self) -> None:
        token = "a1b2c3d4" * 4
        ok, _, status = oracle.evaluate_clean_verdict(f"{token}:1\n", token, 0, "")
        self.assertTrue(ok)
        self.assertEqual(status, "ok")

        # Spoofed/missing token fails.
        ok_spoof, _, status_spoof = oracle.evaluate_clean_verdict("1\n", token, 0, f"{token}:1\n")
        self.assertFalse(ok_spoof)
        self.assertEqual(status_spoof, "CANARY MISMATCH")

        # Mismatch fails.
        ok_mm, _, status_mm = oracle.evaluate_clean_verdict(f"{token}:0\n", token, 0, "")
        self.assertFalse(ok_mm)
        self.assertEqual(status_mm, "CANARY MISMATCH")

        # Crash fails even if text matches.
        ok_crash, crashed, status_crash = oracle.evaluate_clean_verdict(
            f"{token}:1\n", token, 139, "Segmentation fault"
        )
        self.assertFalse(ok_crash)
        self.assertTrue(crashed)
        self.assertEqual(status_crash, "CRASH")


class VerificationLoopTests(unittest.TestCase):
    def test_gdb_and_clean_phases_pass_with_distinct_canaries_and_addrs(self) -> None:
        spec = make_uaf_spec()
        observed_canaries: list[str] = []
        observed_addrs: list[str] = []

        def fake_exec(cmd, *, container, env_vars=None, timeout=60, cwd=None):
            if cmd[0] == "gdb":
                script_path = Path(cmd[cmd.index("-x") + 1])
                cfg = None
                for line in script_path.read_text(encoding="utf-8").splitlines():
                    if line.startswith("CONFIG = "):
                        cfg = json.loads(line[len("CONFIG = "):])
                        break
                assert cfg is not None
                assert env_vars["WRITE_CANARY"] == cfg["canary_hex"]
                addr = hex(int(cfg["addr_hint"]) + int(cfg["intra_offset"]))
                observed_canaries.append(cfg["canary_hex"])
                observed_addrs.append(addr)
                Path(cfg["result_path"]).write_text(json.dumps({
                    "target_addr": addr,
                    "uaf_checked": True,
                    "free_hits": 1,
                    "use_hits": 1,
                    "stale_ptr_hits": 1,
                    "freed_count": 1,
                    "eval_errors": [],
                    "exit_checked": True,
                    "canary_matched": True,
                    "observed_hex": cfg["canary_hex"],
                    "memory_error": None,
                    "crash_signal": None,
                    "exit_code": 0,
                    "setup_error": None,
                }), encoding="utf-8")
                return 0, "", ""

            # Clean-run via LD_PRELOAD: verify LD_PRELOAD/ORACLE_WRITE_CFG are not in outer env_vars.
            assert "LD_PRELOAD" not in env_vars
            assert "ORACLE_WRITE_CFG" not in env_vars
            verdict_path = Path(cmd[4])
            assert cmd[5] == "/tmp/fake_write_preload.so"
            cfg_lines = Path(cmd[6]).read_text(encoding="utf-8").splitlines()
            canary_hex = cfg_lines[1]
            auth_token = cfg_lines[3]
            assert env_vars["WRITE_CANARY"] == canary_hex
            observed_canaries.append(canary_hex)
            verdict_path.write_text(f"{auth_token}:1\n", encoding="utf-8")
            return 0, "ignored stdout", ""

        with mock.patch.object(oracle, "_exec_cmd", side_effect=fake_exec), \
             mock.patch.object(oracle, "ensure_preload_so", return_value="/tmp/fake_write_preload.so"):
            gdb_ok, _, gdb_runs = oracle.phase_gdb_write(
                canary_size=16,
                addr_env="WRITE_TARGET_ADDR",
                canary_env="WRITE_CANARY",
                uaf_spec=spec,
                binary_target="/tmp/php",
                src_dir_target="/tmp/src",
                entry_target="/tmp/entry.php",
                cli_args=[],
                base_env={},
                runs=5,
                container=None,
                timeout=30,
                memory_limit="256M",
                require_clean=True,
            )
            clean_ok, _, clean_runs = oracle.phase_clean_write(
                canary_size=16,
                addr_env="WRITE_TARGET_ADDR",
                canary_env="WRITE_CANARY",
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
        self.assertEqual(len(set(observed_addrs)), 5)

    def test_php_lockdown_args_applied_after_cli_args(self) -> None:
        args = oracle.build_php_args(
            "/work/records/testcases/22062_write.php",
            memory_limit="256M",
            cli_args=["-d", "ffi.enable=true"],
            container="phpbuild",
        )
        self.assertEqual(args[-1], "/work/records/testcases/22062_write.php")
        self.assertIn(f"disable_functions={oracle.DISABLED_FUNCTIONS}", args)
        self.assertIn("file_put_contents", oracle.DISABLED_FUNCTIONS)
        self.assertIn("open_basedir=/work/records/testcases", args)
        self.assertIn("ffi.enable=false", args)
        self.assertGreater(args.index("ffi.enable=false"), args.index("ffi.enable=true"))


if __name__ == "__main__":
    unittest.main()
