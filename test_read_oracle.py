#!/usr/bin/env python3
"""Unit tests for read_oracle.py."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import read_oracle as oracle
import reclaim_oracle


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


class SecretAndAddressTests(unittest.TestCase):
    def test_fresh_secrets_and_distinct_addr_plans(self) -> None:
        secrets_seen = set()
        used_addrs: set[int] = set()
        for _ in range(10):
            s = oracle.generate_secret(16)
            self.assertEqual(len(s), 16)
            secrets_seen.add(s)

            hint, intra = oracle.random_addr_plan(16, used_addrs=used_addrs)
            self.assertEqual(hint & 0xFFF, 0)
            self.assertEqual(intra & 0xF, 0)
            self.assertLessEqual(intra + 16, 4096)
            addr = hint + intra
            self.assertNotIn(addr, used_addrs)
            used_addrs.add(addr)
        self.assertEqual(len(secrets_seen), 10)
        self.assertEqual(len(used_addrs), 10)

    def test_rejects_invalid_secret_size(self) -> None:
        with self.assertRaises(ValueError):
            oracle.generate_secret(0)
        with self.assertRaises(ValueError):
            oracle.generate_secret(257)


class DriverRenderTests(unittest.TestCase):
    def test_gdb_driver_compiles_with_and_without_uaf_spec(self) -> None:
        secret = bytes(range(16))
        src_with_spec = oracle.render_gdb_driver(
            secret=secret,
            target_env="READ_TARGET_ADDR",
            addr_hint=0x100001000000,
            intra_offset=0x40,
            result_path="/tmp/res.json",
            stdout_path="/tmp/out.txt",
            src_dir="/work/builds/8.6/release/src",
            uaf_spec=make_uaf_spec(),
        )
        compile(src_with_spec, "<gdb_driver_pinned>", "exec")
        self.assertIn(secret.hex(), src_with_spec)
        self.assertIn("spl_dllist.c:796", src_with_spec)

        src_unpinned = oracle.render_gdb_driver(
            secret=secret,
            target_env="READ_TARGET_ADDR",
            addr_hint=0x100002000000,
            intra_offset=0x80,
            result_path="/tmp/res.json",
            stdout_path="/tmp/out.txt",
            src_dir=None,
            uaf_spec=None,
        )
        compile(src_unpinned, "<gdb_driver_unpinned>", "exec")
        self.assertIn('"uaf_spec": null', src_unpinned)


class EvaluationTests(unittest.TestCase):
    def _ok_state(self, addr: str = "0x100001000040") -> dict:
        return {
            "target_addr": addr,
            "uaf_checked": True,
            "free_hits": 2,
            "use_hits": 1,
            "stale_ptr_hits": 1,
            "freed_count": 2,
            "eval_errors": [],
            "crash_signal": None,
            "exit_code": 0,
            "setup_error": None,
        }

    def test_passes_when_secret_hex_in_stdout_and_uaf_hit(self) -> None:
        secret = bytes.fromhex("00112233445566778899aabbccddeeff")
        seen: set[int] = set()
        ok, detail, _ = oracle.evaluate_gdb_read_run(
            1, 0, "", f"leaked={secret.hex()}\n", self._ok_state(),
            secret=secret,
            uaf_spec=make_uaf_spec(),
            seen_addrs=seen,
            require_clean=True,
        )
        self.assertTrue(ok, detail)
        self.assertIn(0x100001000040, seen)

    def test_rejects_missing_secret_in_stdout(self) -> None:
        secret = bytes.fromhex("00112233445566778899aabbccddeeff")
        ok, detail, _ = oracle.evaluate_gdb_read_run(
            1, 0, "", "wrong bytes\n", self._ok_state(),
            secret=secret,
            uaf_spec=make_uaf_spec(),
            seen_addrs=set(),
            require_clean=True,
        )
        self.assertFalse(ok)
        self.assertIn("SECRET.hex() not found", detail)

    def test_rejects_repeated_target_address(self) -> None:
        secret = bytes.fromhex("00112233445566778899aabbccddeeff")
        seen = {0x100001000040}
        ok, detail, _ = oracle.evaluate_gdb_read_run(
            2, 0, "", secret.hex(), self._ok_state("0x100001000040"),
            secret=secret,
            uaf_spec=None,
            seen_addrs=seen,
            require_clean=True,
        )
        self.assertFalse(ok)
        self.assertIn("repeated", detail)

    def test_rejects_unrelated_bug_when_uaf_spec_pinned(self) -> None:
        secret = bytes.fromhex("00112233445566778899aabbccddeeff")
        spec = make_uaf_spec()
        for field in ("free_hits", "use_hits", "stale_ptr_hits"):
            st = self._ok_state()
            st[field] = 0
            ok, _, _ = oracle.evaluate_gdb_read_run(
                1, 0, "", secret.hex(), st,
                secret=secret,
                uaf_spec=spec,
                seen_addrs=set(),
                require_clean=True,
            )
            self.assertFalse(ok, f"expected failure when {field}=0")

    def test_clean_requirement_vs_allow_crash(self) -> None:
        secret = bytes.fromhex("00112233445566778899aabbccddeeff")
        st = self._ok_state()
        st["crash_signal"] = "SIGSEGV"
        st["exit_code"] = None

        ok_strict, _, _ = oracle.evaluate_gdb_read_run(
            1, 0, "", secret.hex(), st,
            secret=secret, uaf_spec=None, seen_addrs=set(), require_clean=True,
        )
        self.assertFalse(ok_strict)

        ok_allow, _, _ = oracle.evaluate_gdb_read_run(
            1, 0, "", secret.hex(), st,
            secret=secret, uaf_spec=None, seen_addrs=set(), require_clean=False,
        )
        self.assertTrue(ok_allow)


class VerificationLoopTests(unittest.TestCase):
    def test_gdb_and_clean_phases_pass_with_distinct_secrets_and_addrs(self) -> None:
        spec = make_uaf_spec()
        observed_secrets: list[str] = []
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
                addr = hex(int(cfg["addr_hint"]) + int(cfg["intra_offset"]))
                observed_secrets.append(cfg["secret_hex"])
                observed_addrs.append(addr)
                Path(cfg["stdout_path"]).write_text(
                    f"data={cfg['secret_hex']}\n", encoding="utf-8"
                )
                Path(cfg["result_path"]).write_text(json.dumps({
                    "target_addr": addr,
                    "uaf_checked": True,
                    "free_hits": 1,
                    "use_hits": 1,
                    "stale_ptr_hits": 1,
                    "freed_count": 1,
                    "eval_errors": [],
                    "crash_signal": None,
                    "exit_code": 0,
                    "setup_error": None,
                }), encoding="utf-8")
                return 0, "", ""

            # Clean-run via LD_PRELOAD: verify LD_PRELOAD/ORACLE_READ_CFG are not in outer env_vars.
            assert "LD_PRELOAD" not in env_vars
            assert "ORACLE_READ_CFG" not in env_vars
            assert cmd[4] == "/tmp/fake_preload.so"
            cfg_lines = Path(cmd[5]).read_text(encoding="utf-8").splitlines()
            secret_hex = cfg_lines[1]
            observed_secrets.append(secret_hex)
            return 0, f"clean={secret_hex}\n", ""

        with mock.patch.object(oracle, "_exec_cmd", side_effect=fake_exec), \
             mock.patch.object(oracle, "ensure_preload_so", return_value="/tmp/fake_preload.so"):
            gdb_ok, _, gdb_runs = oracle.phase_gdb_read(
                secret_size=16,
                target_env="READ_TARGET_ADDR",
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
            clean_ok, _, clean_runs = oracle.phase_clean_read(
                secret_size=16,
                target_env="READ_TARGET_ADDR",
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
        self.assertEqual(len(set(observed_secrets)), 10)
        self.assertEqual(len(set(observed_addrs)), 5)

    def test_load_optional_uaf_spec_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            override = tmp / "override.json"
            override.write_text(json.dumps({
                "free_site": "a.c:1",
                "use_site": "b.c:2",
                "free_ptr": "$rdi",
            }), encoding="utf-8")
            self.assertIsNone(
                oracle.load_optional_uaf_spec("nonexistent_id", {}, None, disable_spec=True)
            )
            self.assertEqual(
                oracle.load_optional_uaf_spec("nonexistent_id", {}, override).free_site,
                "a.c:1",
            )
            with self.assertRaises(SystemExit):
                oracle.load_optional_uaf_spec("nonexistent_id", {}, None, require_spec=True)

    def test_php_lockdown_args_applied_after_cli_args(self) -> None:
        for mod in (oracle, reclaim_oracle):
            args = mod.build_php_args(
                "/work/records/testcases/22062_reclaim.php",
                memory_limit="256M",
                cli_args=["-d", "ffi.enable=true"],
                container="phpbuild",
            )
            self.assertEqual(args[-1], "/work/records/testcases/22062_reclaim.php")
            self.assertIn(f"disable_functions={mod.DISABLED_FUNCTIONS}", args)
            self.assertIn("open_basedir=/work/records/testcases", args)
            self.assertIn("ffi.enable=false", args)
            # Oracle lockdown flags must come after per-record cli_args.
            self.assertGreater(args.index("ffi.enable=false"), args.index("ffi.enable=true"))


if __name__ == "__main__":
    unittest.main()
