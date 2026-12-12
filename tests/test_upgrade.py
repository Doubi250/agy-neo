"""Offline regression checks for the ARM64 encoder, wrapper, and context indicator."""

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from agy_patch.asm import branch_target, encode_b, encode_bl
from consult_gemini.service import normalize_model


ROOT = Path(__file__).resolve().parents[1]


class BranchTests(unittest.TestCase):
    def test_signed_26_bit_displacement(self):
        pc = 0x10152C694
        for encode in (encode_b, encode_bl):
            for delta in (-(1 << 27), -4, 0, 4, (1 << 27) - 4):
                word = int.from_bytes(encode(pc, pc + delta), "little")
                self.assertEqual(branch_target(word, pc), pc + delta)
            for delta in (-(1 << 27) - 4, 2, 1 << 27):
                with self.assertRaises(ValueError):
                    encode(pc, pc + delta)


class ShellTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.env = {"HOME": tmp.name, "PATH": os.environ["PATH"], "TERM": "xterm-256color"}
        self.config = self.home / ".gemini"
        self.config.mkdir()
        stub = self.home / ".local/bin/agy-bin"
        stub.parent.mkdir(parents=True)
        stub.write_text(
            '#!/bin/sh\nprintf "%s\\0" "$AGY_CLI_AUTO_COMPACT_OVERRIDE" '
            '"$AGY_LLM_GATEWAY_MODELS" "$AGY_LLM_GATEWAY_URL" "$@"\n'
        )
        stub.chmod(0o755)

    def wrapper(self, *args, **env):
        out = subprocess.check_output([ROOT / "hub-wrapper.sh", *args], text=True, env=self.env | env)
        return out.rstrip("\0").split("\0")

    def test_settings_and_prompts(self):
        prompt = 'Explain --hub and {"modelProvider":"gemini"}'
        setting = '{"modelProvider": "gemini","other":{"modelProvider":"gemini"}}'
        for args in (["-p", prompt], ["--prompt", "--hub"], ["--", "--hub"], ["--settings", "config.json"]):
            self.assertEqual(self.wrapper(*args), ["512K", "", "", *args])
        (self.config / "agy-gateway.env").write_text("AGY_LLM_GATEWAY_MODELS=gemini-4-carbon-high\n")
        for args in (["--settings", setting], ["--settings=" + setting]):
            for mode in ("", "on"):
                _, models, url, *actual = self.wrapper(*args, "-p", prompt, AGY_LOCAL_GATEWAY=mode)
                self.assertEqual(models, "gemini-4-carbon-high")
                self.assertTrue(url)
                self.assertEqual(actual[-2:], ["-p", prompt])
                self.assertEqual(json.loads(actual[-3].removeprefix("--settings=")),
                                 {"modelProvider": "", "other": {"modelProvider": "gemini"}})
            self.assertEqual(self.wrapper(*args, AGY_LOCAL_GATEWAY="off"), ["512K", "", "", *args])

    def test_gateway_model_selection(self):
        settings = '{"modelProvider":"gemini","model":"gpt-6.3-astra(high)"}'
        args = self.wrapper("--settings", settings)[3:]
        self.assertEqual(args[0], "--model=gpt-6.3-astra(high)")
        for override in (["--model", "gemini-4-carbon-high"], ["--model=gemini-4-carbon-high"]):
            args = self.wrapper("--settings", settings, *override)[3:]
            self.assertEqual(args[0], "--settings")
            self.assertEqual(args[2:], override)

    def test_compaction_policy(self):
        config = self.config / "antigravity-cli/agy-neo.conf"
        config.parent.mkdir()
        for value in ("", "off", "default", "0"):
            config.write_text(f"AUTO_COMPACT_WINDOW={value}\n")
            self.assertEqual(self.wrapper("--version")[0], "off")
            self.assertEqual(self.wrapper("--version", AGY_CLI_AUTO_COMPACT_OVERRIDE="80%")[0], "80%")

    def test_actual_usage_against_active_window(self):
        # The CLI's estimate (12,800) and real prompt usage (153,600) need not agree.
        for version, ceiling, expected in (("1.5.28", 1048576, "30%"), ("1.5.30", 512000, "30%"),
                                           ("1.5.30", 256000, "60%"), ("1.5.30", 838860, "18%")):
            payload = {"version": version, "context_window": {
                "total_input_tokens": 12800, "context_window_size": 1048576,
                "used_percentage": 12800 * 100 / ceiling,
                "current_usage": {"input_tokens": 152600, "cache_read_input_tokens": 1000},
            }}
            out = subprocess.check_output([ROOT / "statusline.sh"], input=json.dumps(payload),
                                          text=True, env=self.env)
            self.assertIn(expected, re.sub(r"\x1b\[[0-9;]*m", "", out))

    def test_acp_uses_a_base_model_and_separate_effort(self):
        self.assertEqual(normalize_model("gemini-4-neon-xhigh"), "gemini-4-neon")
        self.assertEqual(normalize_model("gemini-4-carbon-medium"), "gemini-4-carbon")


if __name__ == "__main__":
    unittest.main()
