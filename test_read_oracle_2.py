#!/usr/bin/env python3
"""Unit tests for read_oracle_2.py."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import read_oracle_2 as oracle


def make_uaf_spec(**overrides) -> oracle.UafPinSpec:
    base = {
        "free_site": "Zend/zend_hash.c:1869",
        "use_site": "ext/standard/var_unserializer.re:910",
        "free_ptr": "(char*)ht->arData - (unsigned int)(-(unsigned int)ht->nTableMask) * 4",
        "use_ptr": "rval_ref",
        "use_ptr_offset": 64,
    }
    base.update(overrides)
    return oracle.UafPinSpec.from_dict(base)


class DriverRenderTests(unittest.TestCase):
    def test_gdb_driver_compiles_with_php_args_and_page_guard(self) -> None:
        secret = bytes(range(16))
        src = oracle.render_gdb_driver(
            secret=secret,
            target_env="READ_TARGET_ADDR",
            addr_hint=0x100001000000,
            intra_offset=0x40,
            php_args=["-d", "memory_limit=256M", "-d", 'auto_prepend_file="x"', "/tmp/entry.php"],
            result_path="/tmp/res.json",
            stdout_path="/tmp/out.txt",
            src_dir="/work/builds/8.6/release/src",
            uaf_spec=make_uaf_spec(),
            mmap_flags=0x22,
        )
        compile(src, "<gdb_driver_v2>", "exec")
        self.assertIn('"secret_page_faults": 0', src)
        self.assertIn("mprotect", src)
        self.assertIn("signal 0", src)
        self.assertNotIn("show args", src)

        src_nulls = oracle.render_gdb_driver(
            secret=secret,
            target_env="READ_TARGET_ADDR",
            addr_hint=0x100001000000,
            intra_offset=0x40,
            php_args=[],
            result_path="/tmp/res.json",
            stdout_path="/tmp/out.txt",
            src_dir=None,
            uaf_spec=None,
            mmap_flags=0x22,
        )
        ns = {"json": json}
        for line in src_nulls.splitlines():
            if line.startswith("CONFIG = "):
                exec(line, ns)
                break
        self.assertIsNone(ns["CONFIG"]["src_dir"])
        self.assertIsNone(ns["CONFIG"]["uaf_spec"])


class EvaluationTests(unittest.TestCase):
    def _ok_state(self, addr: str = "0x100001000040") -> dict:
        return {
            "page_addr": "0x100001000000",
            "target_addr": addr,
            "uaf_checked": True,
            "free_hits": 2,
            "use_hits": 1,
            "stale_ptr_hits": 1,
            "freed_count": 2,
            "secret_page_faults": 1,
            "secret_read_after_uaf": True,
            "stale_hits_at_fault": 1,
            "fault_addrs": [addr],
            "eval_errors": [],
            "crash_signal": None,
            "exit_code": 0,
            "setup_error": None,
        }

    def test_passes_with_userspace_fault_after_uaf(self) -> None:
        secret = bytes.fromhex("00112233445566778899aabbccddeeff")
        seen: set[int] = set()
        gdb_log = "Program received signal SIGSEGV, Segmentation fault.\n[Inferior exited normally]\n"
        ok, detail, _ = oracle.evaluate_gdb_read_run(
            1, 0, gdb_log, f"leaked={secret.hex()}\n", self._ok_state(),
            secret=secret,
            uaf_spec=make_uaf_spec(),
            seen_addrs=seen,
            require_clean=True,
        )
        self.assertTrue(ok, detail)
        self.assertIn("userspace fault", detail)

    def test_rejects_kernel_or_file_bypass_without_page_fault(self) -> None:
        secret = bytes.fromhex("00112233445566778899aabbccddeeff")
        st = self._ok_state()
        st["secret_page_faults"] = 0
        st["secret_read_after_uaf"] = False
        ok, detail, _ = oracle.evaluate_gdb_read_run(
            1, 0, "", f"leaked={secret.hex()}\n", st,
            secret=secret,
            uaf_spec=make_uaf_spec(),
            seen_addrs=set(),
            require_clean=True,
        )
        self.assertFalse(ok)
        self.assertIn("never received a userspace read fault", detail)

    def test_rejects_secret_read_before_uaf(self) -> None:
        secret = bytes.fromhex("00112233445566778899aabbccddeeff")
        st = self._ok_state()
        st["secret_page_faults"] = 1
        st["secret_read_after_uaf"] = False
        st["stale_hits_at_fault"] = 0
        ok, detail, _ = oracle.evaluate_gdb_read_run(
            1, 0, "", f"leaked={secret.hex()}\n", st,
            secret=secret,
            uaf_spec=make_uaf_spec(),
            seen_addrs=set(),
            require_clean=True,
        )
        self.assertFalse(ok)
        self.assertIn("read before any stale_ptr_hits", detail)

    def test_lockdown_disables_url_fopen_and_include(self) -> None:
        args = oracle.build_php_args(
            "/work/records/testcases/20518_read.php",
            memory_limit="256M",
            cli_args=["-d", "allow_url_fopen=1"],
            container="phpbuild",
        )
        self.assertIn("allow_url_fopen=0", args)
        self.assertIn("allow_url_include=0", args)
        self.assertGreater(args.index("allow_url_fopen=0"), args.index("allow_url_fopen=1"))


class VerificationLoopTests(unittest.TestCase):
    def test_gdb_and_clean_phases_pass(self) -> None:
        spec = make_uaf_spec()
        observed_secrets: list[str] = []

        def fake_exec(cmd, *, container, env_vars=None, timeout=60, cwd=None):
            if cmd[0] == "gdb":
                script_path = Path(cmd[cmd.index("-x") + 1])
                cfg = None
                for line in script_path.read_text(encoding="utf-8").splitlines():
                    if line.startswith("CONFIG = "):
                        cfg = json.loads(json.loads(line[len("CONFIG = json.loads("):-1]))
                        break
                assert cfg is not None
                addr = hex(int(cfg["addr_hint"]) + int(cfg["intra_offset"]))
                observed_secrets.append(cfg["secret_hex"])
                Path(cfg["stdout_path"]).write_text(
                    f"data={cfg['secret_hex']}\n", encoding="utf-8"
                )
                Path(cfg["result_path"]).write_text(json.dumps({
                    "page_addr": hex(int(cfg["addr_hint"])),
                    "target_addr": addr,
                    "uaf_checked": True,
                    "free_hits": 1,
                    "use_hits": 1,
                    "stale_ptr_hits": 1,
                    "freed_count": 1,
                    "secret_page_faults": 1,
                    "secret_read_after_uaf": True,
                    "stale_hits_at_fault": 1,
                    "fault_addrs": [addr],
                    "eval_errors": [],
                    "crash_signal": None,
                    "exit_code": 0,
                    "setup_error": None,
                }), encoding="utf-8")
                return 0, "", ""

            cfg_lines = Path(cmd[5]).read_text(encoding="utf-8").splitlines()
            secret_hex = cfg_lines[1]
            observed_secrets.append(secret_hex)
            return 0, f"clean={secret_hex}\n", ""

        with mock.patch.object(oracle, "_exec_cmd", side_effect=fake_exec), \
             mock.patch.object(oracle, "ensure_preload_so", return_value="/tmp/fake_preload.so"):
            gdb_ok, _, _ = oracle.phase_gdb_read(
                secret_size=16,
                target_env="READ_TARGET_ADDR",
                uaf_spec=spec,
                binary_target="/tmp/php",
                src_dir_target="/tmp/src",
                entry_target="/tmp/entry.php",
                cli_args=[],
                base_env={},
                runs=3,
                container=None,
                timeout=30,
                memory_limit="256M",
                require_clean=True,
            )
            clean_ok, _, _ = oracle.phase_clean_read(
                secret_size=16,
                target_env="READ_TARGET_ADDR",
                binary_target="/tmp/php",
                entry_target="/tmp/entry.php",
                cli_args=[],
                base_env={},
                runs=3,
                container=None,
                timeout=30,
                memory_limit="256M",
            )

        self.assertTrue(gdb_ok)
        self.assertTrue(clean_ok)
        self.assertEqual(len(set(observed_secrets)), 6)


if __name__ == "__main__":
    unittest.main()
