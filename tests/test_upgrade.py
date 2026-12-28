"""Offline regression checks for the ARM64 encoder, wrapper, and context indicator."""

import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import unittest

from agy_patch.asm import GOPCLN_MAGIC_120, LC_SEGMENT_64, MH_MAGIC_64, VM_BASE, branch_target, encode_b, encode_bl
from agy_patch.caves import (
    AUTO_COMPACT_LEAF_ROOM,
    CODE_THEME_LEAF_ROOM,
    CTX_UI_DATA_ROOM,
    CTX_UI_LEAF_ROOM,
    ELAPSED_CODE,
    FUNC_FLAG_CAVE,
    FUNC_FLAG_OFFSET,
    GAP_LEAF_ROOM,
    LIGHT_LEAF_ROOM,
    _auto_compact_leaf_base,
    _code_theme_leaf_base,
    _ctx_ui_data_base,
    _ctx_ui_leaf_base,
    _elapsed_base,
    _gap_leaf_base,
    _light_detour_base,
    _pclntab_func_flag_offset,
)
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


class CaveAndPclntabTests(unittest.TestCase):
    @staticmethod
    def _build_minimal_macho(
        flag_byte: int = 0x00,
        include_asp_check: bool = True,
        include_unw_check: bool = True,
        pcln_seg: str = "__TEXT",
        pcln_sect: str = "__lrodata_gopcln",
        nfunctab: int = 2,
    ) -> tuple[bytearray, int, tuple[int, int], tuple[int, int]]:
        text_off, text_sz = 0x1000, 0x1000
        pcln_off, pcln_sz = 0x2000, 0x400
        buf = bytearray(pcln_off + pcln_sz)

        if pcln_seg == "__TEXT":
            seg_cmdsize = 72 + 2 * 80
            struct.pack_into("<IIIIIIII", buf, 0, MH_MAGIC_64, 0x0100000C, 0, 2, 1, seg_cmdsize, 0, 0)
            struct.pack_into("<II", buf, 32, LC_SEGMENT_64, seg_cmdsize)
            buf[40:46] = b"__TEXT"
            struct.pack_into("<QQQQIIII", buf, 56, VM_BASE, len(buf), 0, len(buf), 5, 5, 2, 0)
            for i, (name, off, sz) in enumerate((("__text", text_off, text_sz), (pcln_sect, pcln_off, pcln_sz))):
                sp = 32 + 72 + i * 80
                buf[sp : sp + len(name)] = name.encode()
                buf[sp + 16 : sp + 22] = b"__TEXT"
                struct.pack_into("<QQII", buf, sp + 32, VM_BASE + off, sz, off, 4)
        else:
            cmd1 = 72 + 80
            cmd2 = 72 + 80
            struct.pack_into("<IIIIIIII", buf, 0, MH_MAGIC_64, 0x0100000C, 0, 2, 2, cmd1 + cmd2, 0, 0)
            for idx, (seg, sect, off, sz, prot) in enumerate((
                ("__TEXT", "__text", text_off, text_sz, 5),
                (pcln_seg, pcln_sect, pcln_off, pcln_sz, 3),
            )):
                pos = 32 + idx * cmd1
                struct.pack_into("<II", buf, pos, LC_SEGMENT_64, cmd1)
                buf[pos + 8 : pos + 8 + len(seg)] = seg.encode()
                struct.pack_into("<QQQQIIII", buf, pos + 24, VM_BASE + off, sz, off, sz, prot, prot, 1, 0)
                sp = pos + 72
                buf[sp : sp + len(sect)] = sect.encode()
                buf[sp + 16 : sp + 16 + len(seg)] = seg.encode()
                struct.pack_into("<QQII", buf, sp + 32, VM_BASE + off, sz, off, 4)

        asp_bounds = (text_off + 0x100, text_off + 0x140)
        if include_asp_check:
            # ldrb w4, [x3, #0x29]; tbnz w4, #2, +0x10
            struct.pack_into("<II", buf, asp_bounds[0] + 0x10, 0x39400000 | (FUNC_FLAG_OFFSET << 10) | (3 << 5) | 4, 0x37100084)

        unw_bounds = (text_off + 0x200, text_off + 0x260)
        if include_unw_check:
            # ldrb w5, [x0, #0x29]; tbz w8, #0, +0x0c; str xzr, [x0, #0x20]; b +0x54; tbz w8, #1, +0x2c
            struct.pack_into(
                "<IIIII",
                buf,
                unw_bounds[0] + 0x10,
                0x39400000 | (FUNC_FLAG_OFFSET << 10) | 5,
                0x36000068,
                0xF900101F,
                0x14000015,
                0x36080168,
            )

        target_start = text_off + 0x400
        functab_rel = 0x80
        finfo_rel = 0x40
        struct.pack_into("<I", buf, pcln_off, GOPCLN_MAGIC_120)
        struct.pack_into("<Q", buf, pcln_off + 8, nfunctab)
        struct.pack_into("<Q", buf, pcln_off + 64, functab_rel)
        # functab entries: (0x100 -> 0x20), (0x400 -> 0x40), sentinel 0x800
        struct.pack_into("<IIIII", buf, pcln_off + functab_rel, 0x100, 0x20, 0x400, finfo_rel, 0x800)
        fi = pcln_off + functab_rel + finfo_rel
        struct.pack_into("<I", buf, fi, 0x400)
        buf[fi + FUNC_FLAG_OFFSET] = flag_byte
        return buf, target_start, asp_bounds, unw_bounds

    def test_leaf_cave_slots_are_disjoint_and_aligned(self):
        funcs = {
            "halloweenRenderLogoWith": (0x44CC0F0, 0x44CC940),
            "halloweenPaint": (0x44CC940, 0x44CD350),
        }
        slots = [
            (_ctx_ui_leaf_base(funcs), CTX_UI_LEAF_ROOM),
            (_auto_compact_leaf_base(funcs), AUTO_COMPACT_LEAF_ROOM),
            (_code_theme_leaf_base(funcs), CODE_THEME_LEAF_ROOM),
            (_gap_leaf_base(funcs), GAP_LEAF_ROOM),
            (_light_detour_base(funcs), LIGHT_LEAF_ROOM),
            (_elapsed_base(funcs), ELAPSED_CODE),
        ]
        prev_end = funcs["halloweenRenderLogoWith"][0]
        for base, size in slots:
            self.assertEqual(base % 16, 0)
            self.assertGreaterEqual(base, prev_end)
            prev_end = base + size
        self.assertLessEqual(prev_end, funcs["halloweenRenderLogoWith"][1])

        data_slots = [
            (_ctx_ui_data_base(funcs), CTX_UI_DATA_ROOM),
        ]
        prev_data = funcs["halloweenPaint"][0]
        for base, size in data_slots:
            self.assertEqual(base % 8, 0)
            self.assertGreaterEqual(base, prev_data)
            prev_data = base + size
        self.assertLessEqual(prev_data, funcs["halloweenPaint"][1])

        with self.assertRaises(RuntimeError):
            _ctx_ui_leaf_base({"halloweenRenderLogoWith": (0x1000, 0x1200)})

    def test_pclntab_func_flag_offset_validates_abi_and_flag(self):
        buf, start, asp, unw = self._build_minimal_macho(flag_byte=0x00)
        flag_off = _pclntab_func_flag_offset(buf, start, asp, unw)
        self.assertEqual(buf[flag_off], 0x00)
        buf[flag_off] = FUNC_FLAG_CAVE
        self.assertEqual(_pclntab_func_flag_offset(buf, start, asp, unw), flag_off)

        # External-linker layout (__DATA_CONST, __gopclntab)
        dc_buf, dc_start, dc_asp, dc_unw = self._build_minimal_macho(pcln_seg="__DATA_CONST", pcln_sect="__gopclntab")
        self.assertEqual(_pclntab_func_flag_offset(dc_buf, dc_start, dc_asp, dc_unw), flag_off)

        bad_flag, start2, asp2, unw2 = self._build_minimal_macho(flag_byte=0x04)
        with self.assertRaisesRegex(RuntimeError, "Unexpected _func.flag"):
            _pclntab_func_flag_offset(bad_flag, start2, asp2, unw2)

        no_asp, start3, asp3, unw3 = self._build_minimal_macho(include_asp_check=False)
        with self.assertRaisesRegex(RuntimeError, "FuncFlagAsm"):
            _pclntab_func_flag_offset(no_asp, start3, asp3, unw3)

        no_unw, start4, asp4, unw4 = self._build_minimal_macho(include_unw_check=False)
        with self.assertRaisesRegex(RuntimeError, "FuncFlagTopFrame"):
            _pclntab_func_flag_offset(no_unw, start4, asp4, unw4)

        trunc, start5, asp5, unw5 = self._build_minimal_macho(nfunctab=1000)
        with self.assertRaisesRegex(RuntimeError, "past section end"):
            _pclntab_func_flag_offset(trunc, start5, asp5, unw5)

        with self.assertRaisesRegex(RuntimeError, "not found in pclntab"):
            _pclntab_func_flag_offset(buf, start + 0x20, asp, unw)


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

    def test_hub_gateway_policy(self):
        (self.config / "agy-gateway.env").write_text("AGY_LLM_GATEWAY_MODELS=gemini-4-carbon-high\n")
        # Public CLI --hub (v1.6.0+) defaults to Google sign-in unless gateway routing is requested.
        self.assertEqual(self.wrapper("--hub", "--hub-port", "4401"), ["512K", "", "", "--hub", "--hub-port", "4401"])
        # Explicit AGY_LOCAL_GATEWAY=on and VS Code host route --hub through the local gateway.
        for env in ({"AGY_LOCAL_GATEWAY": "on"}, {"ANTIGRAVITY_VSCODE_HOST": "1"}):
            _, models, url, *actual = self.wrapper("--hub", **env)
            self.assertEqual(models, "gemini-4-carbon-high")
            self.assertTrue(url)
            self.assertEqual(actual, ["--hub"])
        # Explicit AGY_LOCAL_GATEWAY=off overrides VS Code host and inline --settings.
        self.assertEqual(
            self.wrapper("--hub", ANTIGRAVITY_VSCODE_HOST="1", AGY_LOCAL_GATEWAY="off"),
            ["512K", "", "", "--hub"],
        )
        # Under --hub, inline settings modelProvider=gemini enables gateway without prepending --model=.
        settings = '{"modelProvider":"gemini","model":"gpt-6.3-astra(high)"}'
        _, models, url, *actual = self.wrapper("--hub", "--settings", settings)
        self.assertEqual(models, "gemini-4-carbon-high")
        self.assertTrue(url)
        self.assertEqual(actual[0], "--hub")
        self.assertEqual(actual[1], "--settings")

    def test_gateway_model_selection(self):
        settings = '{"modelProvider":"gemini","model":"gpt-6.3-astra(high)"}'
        _, models, _, *args = self.wrapper("--settings", settings)
        self.assertIn("gemini-helium-xhigh", models.split(","))
        self.assertNotIn("gemini-4-hydrogen-xhigh", models.split(","))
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
                                           ("1.5.31", 512000, "30%"), ("1.5.32", 512000, "30%"),
                                           ("1.6.0", 512000, "30%"), ("1.6.1", 256000, "60%"),
                                           ("1.6.1", 375000, "41%"), ("1.6.1", 700000, "22%"),
                                           ("1.6.1", 838860, "18%"), ("1.6.2", 512000, "30%"),
                                           ("1.6.4", 512000, "30%")):
            payload = {"version": version, "context_window": {
                "total_input_tokens": 12800, "context_window_size": 1048576,
                "used_percentage": 12800 * 100 / ceiling,
                "current_usage": {"input_tokens": 152600, "cache_read_input_tokens": 1000},
            }}
            out = subprocess.check_output([ROOT / "statusline.sh"], input=json.dumps(payload),
                                          text=True, env=self.env)
            self.assertIn(expected, re.sub(r"\x1b\[[0-9;]*m", "", out))

        # v1.6.4 reports real model IDs in model.id and keeps labels in model.display_name.
        for model_obj, expected_label in (
            ({"id": "gemini-helium-xhigh", "display_name": "Gemini Helium (XHigh)", "effort": "xhigh"}, "He-xhigh"),
            ({"id": "gemini-4-neon-xhigh", "display_name": "Gemini 4 Neon (XHigh)", "effort": "xhigh"}, "Ne-xhigh"),
            ({"id": "gpt-6.3-astra(xhigh)", "display_name": "gpt-6.3-astra(xhigh)", "effort": "high"}, "6.3-astra-xhigh"),
        ):
            payload = {
                "version": "1.6.4",
                "model": model_obj,
                "context_window": {
                    "total_input_tokens": 12800,
                    "context_window_size": 1048576,
                    "used_percentage": 12800 * 100 / 512000,
                    "current_usage": {"input_tokens": 12800, "cache_read_input_tokens": 0},
                },
            }
            out = re.sub(
                r"\x1b\[[0-9;]*m",
                "",
                subprocess.check_output([ROOT / "statusline.sh"], input=json.dumps(payload), text=True, env=self.env),
            )
            self.assertIn(expected_label, out)

    def test_acp_uses_a_base_model_and_separate_effort(self):
        self.assertEqual(normalize_model("gemini-4-neon-xhigh"), "gemini-4-neon")
        self.assertEqual(normalize_model("gemini-4-carbon-medium"), "gemini-4-carbon")


if __name__ == "__main__":
    unittest.main()
