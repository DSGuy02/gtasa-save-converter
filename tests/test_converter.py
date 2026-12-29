"""Comprehensive tests for bidirectional GTA:SA save conversion (PC <-> Android).

Uses Python's built-in `unittest` so the entire project + test suite has zero external
dependencies (`python3 -m unittest discover -s tests -v`), while remaining 100%
compatible with `pytest`.
"""
from __future__ import annotations

import copy
import datetime
import json
import os
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from gtasa_save_converter.constants import (
    ANDROID_DEFAULT_FILE_SIZE,
    ANDROID_MAIN_SIZE,
    ANDROID_POSTEFFECTS_BODY_SIZE,
    ANDROID_RADAR_BLIPS_V4,
    ANDROID_VAR_SPACE_SIZE,
    ANDROID_VERSION_ID_V4,
    DEFAULT_PC_V1_VERSION_ID,
    DEFAULT_PC_V2_VERSION_ID,
    PC_FILE_SIZE,
    PC_GANGWARS_BODY_SIZE,
    PC_RADAR_BLIPS,
    PC_V1_MAIN_SIZE,
    PC_V2_MAIN_SIZE,
    PC_VAR_SPACE_SIZE,
)
from gtasa_save_converter.converter import (
    ConversionError,
    convert_android_to_pc,
    convert_pc_to_android,
    convert_pc_version,
    convert_save_bytes,
    load_mappings,
)
from gtasa_save_converter.parser import SaveFormatError, compute_checksum, parse_save_bytes, parse_save_file

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CLI_BIN = PROJECT_ROOT / "bin" / "gtasa-convert"
USER_SAVES_DIR = Path(
    os.environ.get("GTASA_USER_SAVES_DIR", PROJECT_ROOT.parent.parent / "resources" / "GTA San Andreas User Files")
)
FIXTURES_DIR = Path(os.environ.get("GTASA_FIXTURES_DIR", PROJECT_ROOT / "fixtures"))

USER_PC_SAVES = sorted(USER_SAVES_DIR.glob("GTASAsf*.b")) if USER_SAVES_DIR.exists() else []
SAMPLE_PC_SAVE = FIXTURES_DIR / "samples" / "valid_pc_save.b"
SAMPLE_ANDROID_V210 = FIXTURES_DIR / "savelab" / "savefiles" / "base.b"
SAMPLE_ANDROID_V108 = FIXTURES_DIR / "samples" / "valid_android_save.b"
ALL_PC_FIXTURES = USER_PC_SAVES + ([SAMPLE_PC_SAVE] if SAMPLE_PC_SAVE.exists() else [])
HAS_ANDROID_SAMPLES = SAMPLE_ANDROID_V210.exists() and SAMPLE_ANDROID_V108.exists()

PASSTHROUGH_BLOCKS = (3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 24, 25, 26, 27)


class TestParsing(unittest.TestCase):
    @unittest.skipUnless(USER_PC_SAVES, "PC save fixtures not found (set GTASA_USER_SAVES_DIR)")
    def test_parse_all_user_pc_saves(self):
        self.assertEqual(len(USER_PC_SAVES), 5)
        for save_path in USER_PC_SAVES:
            with self.subTest(save=save_path.name):
                save = parse_save_file(save_path)
                self.assertEqual(save.platform, "pc")
                self.assertEqual(save.pc_version, "1.0")
                self.assertEqual(save.file_size, PC_FILE_SIZE)
                self.assertTrue(save.checksum_valid)
                self.assertEqual(save.block00.version_id, DEFAULT_PC_V1_VERSION_ID)
                self.assertEqual(save.block01.var_space_size, PC_VAR_SPACE_SIZE)
                self.assertEqual(save.block01.main_script_size, PC_V1_MAIN_SIZE)
                self.assertEqual(save.block01.on_mission_flag_offset, 1636)
                self.assertEqual(len(save.block02.peds), 1)
                self.assertEqual(save.block02.peds[0].ped_type, 0)
                self.assertEqual(len(save.radar_blips), PC_RADAR_BLIPS)
                self.assertEqual(len(save.gang_wars_base), PC_GANGWARS_BODY_SIZE)
                self.assertNotEqual(save.last_mission_key, "")

    @unittest.skipUnless(
        SAMPLE_PC_SAVE.exists() and HAS_ANDROID_SAMPLES,
        "Sample PC/Android fixtures not found (set GTASA_FIXTURES_DIR)",
    )
    def test_parse_sample_pc_and_android_saves(self):
        pc = parse_save_file(SAMPLE_PC_SAVE)
        self.assertEqual(pc.platform, "pc")
        self.assertEqual(pc.pc_version, "1.0")
        self.assertTrue(pc.checksum_valid)
        self.assertEqual(pc.block00.save_name, "End Of The Line")
        self.assertEqual(pc.last_mission_key, "RIOT_4")

        a210 = parse_save_file(SAMPLE_ANDROID_V210)
        self.assertEqual(a210.platform, "android")
        self.assertEqual(a210.android_layout, "2.10")
        self.assertEqual(a210.android_format_version, 4)
        self.assertEqual(a210.file_size, ANDROID_DEFAULT_FILE_SIZE)
        self.assertTrue(a210.checksum_valid)
        self.assertEqual(a210.block00.version_id, ANDROID_VERSION_ID_V4)
        self.assertEqual(a210.block00.save_name, "RACE21")
        self.assertEqual(a210.block01.var_space_size, ANDROID_VAR_SPACE_SIZE)
        self.assertEqual(a210.block01.main_script_size, ANDROID_MAIN_SIZE)
        self.assertEqual(a210.block01.on_mission_flag_offset, 1632)
        self.assertEqual(a210.block01.save_game_state_type, 6)
        self.assertEqual(len(a210.radar_blips), ANDROID_RADAR_BLIPS_V4)
        self.assertEqual(len(a210.post_effects_raw), ANDROID_POSTEFFECTS_BODY_SIZE)
        self.assertEqual(len(a210.briefs), 20)

        # valid_android_save.b has 2 extra trailing CRLF bytes (195,002 B) -> tolerated cleanly
        self.assertEqual(SAMPLE_ANDROID_V108.stat().st_size, 195_002)
        a108 = parse_save_file(SAMPLE_ANDROID_V108)
        self.assertEqual(a108.platform, "android")
        self.assertEqual(a108.android_layout, "1.08")
        self.assertEqual(a108.file_size, ANDROID_DEFAULT_FILE_SIZE)
        self.assertTrue(a108.checksum_valid)
        self.assertEqual(a108.block00.save_name, "INTRO_1")


class TestPcToAndroid(unittest.TestCase):
    @unittest.skipUnless(ALL_PC_FIXTURES, "PC save fixtures not found (set GTASA_USER_SAVES_DIR)")
    def test_convert_all_pc_saves_both_android_layouts(self):
        m = load_mappings()
        for layout in ("2.10", "1.08"):
            for save_path in ALL_PC_FIXTURES:
                with self.subTest(save=save_path.name, layout=layout):
                    pc = parse_save_file(save_path)
                    res = convert_pc_to_android(pc, android_layout=layout)
                    self.assertEqual(res.warnings, [], f"Unexpected warnings for {save_path.name}: {res.warnings}")
                    self.assertEqual(res.stats["ips_fallback"], 0)
                    self.assertEqual(len(res.raw_bytes), ANDROID_DEFAULT_FILE_SIZE)
                    self.assertEqual(
                        compute_checksum(res.raw_bytes),
                        struct.unpack_from("<I", res.raw_bytes, -4)[0],
                    )

                    reparsed = parse_save_bytes(res.raw_bytes)
                    self.assertEqual(reparsed.platform, "android")
                    self.assertEqual(reparsed.android_layout, layout)
                    self.assertTrue(reparsed.checksum_valid)
                    self.assertEqual(reparsed.block00.version_id, ANDROID_VERSION_ID_V4)
                    self.assertEqual(reparsed.block00.save_name, pc.last_mission_key)
                    self.assertEqual(reparsed.block00.game_time_ms, pc.block00.game_time_ms)
                    self.assertEqual(reparsed.block01.var_space_size, ANDROID_VAR_SPACE_SIZE)
                    self.assertEqual(reparsed.block01.main_script_size, ANDROID_MAIN_SIZE)
                    self.assertEqual(reparsed.block01.on_mission_flag_offset, 1632)
                    self.assertEqual(reparsed.block01.save_game_state_type, 6)
                    self.assertEqual(reparsed.block01.is_odd_job, 0)
                    self.assertEqual(reparsed.block01.resource_manager_raw, b"\x00\x00")

                    # Verify active GOSUB return address of psave1 matches stock Android base.b (0x175a7)
                    psave = [t for t in reparsed.block01.threads if t.name == "psave1"]
                    self.assertEqual(len(psave), 1)
                    self.assertEqual(psave[0].stack_depth, 1)
                    self.assertEqual(psave[0].relative_return_stack[0], 0x175A7)

                    # Verify ms_skip thread spawned at exact idle IP 0x34a9e with matching game_time_ms
                    ms_skip = [t for t in reparsed.block01.threads if t.name == "ms_skip"]
                    self.assertEqual(len(ms_skip), 1)
                    self.assertEqual(ms_skip[0].relative_ip, 0x34A9E)
                    self.assertEqual(ms_skip[0].streamed_script_index, -1)
                    self.assertEqual(
                        struct.unpack_from("<I", ms_skip[0].flags_tail, 8)[0],
                        pc.block00.game_time_ms,
                    )

                    # Verify Mobile-only startup globals in 0x1798..0x2cdc and dynamic game_time at 0x1860
                    self.assertEqual(
                        struct.unpack_from("<I", reparsed.block01.script_space, m["mobile_gametime_global_offset"])[0],
                        pc.block00.game_time_ms,
                    )
                    for off, val in m["mobile_startup_globals"]:
                        self.assertEqual(struct.unpack_from("<i", reparsed.block01.script_space, off)[0], val)

                    # Verify pools, blips, GangWars, PostEffects, Briefs, and identical pass-through blocks
                    self.assertEqual(len(reparsed.block02.peds), 1)
                    self.assertAlmostEqual(reparsed.block02.peds[0].wanted_multiplier, 1.0, places=5)
                    self.assertEqual(reparsed.block02.vehicle_count, 0)
                    self.assertEqual(reparsed.block02.vehicle_tail_handles, (-1, 3, pc.block02.peds[0].handle, -1))
                    self.assertEqual(len(reparsed.block02.objects), len(pc.block02.objects))
                    self.assertEqual(len(reparsed.radar_blips), ANDROID_RADAR_BLIPS_V4)
                    self.assertEqual(reparsed.radar_blips[:PC_RADAR_BLIPS], pc.radar_blips)
                    self.assertEqual(reparsed.gang_wars_base, pc.gang_wars_base)
                    self.assertEqual(reparsed.gang_wars_mobile_ext, b"\x00\x00\x00\x00\xff\xff\xff\xff")
                    self.assertEqual(len(reparsed.post_effects_raw), ANDROID_POSTEFFECTS_BODY_SIZE)
                    self.assertEqual(len(reparsed.briefs), 20)
                    self.assertTrue(all(lbl == b"" for lbl, _ in reparsed.briefs))
                    for blk in PASSTHROUGH_BLOCKS:
                        self.assertEqual(reparsed.raw_blocks[blk], pc.raw_blocks[blk], f"Block {blk} differed")


class TestAndroidToPc(unittest.TestCase):
    @unittest.skipUnless(HAS_ANDROID_SAMPLES, "Android sample fixtures not found (set GTASA_FIXTURES_DIR)")
    def test_convert_android_saves_to_pc_v1_and_v2(self):
        cases = [
            (SAMPLE_ANDROID_V210, "Military Service"),
            (SAMPLE_ANDROID_V108, "Big Smoke"),
        ]
        for pc_ver in ("1.0", "2.0"):
            for android_path, expected_title in cases:
                with self.subTest(save=android_path.name, pc_ver=pc_ver):
                    and_save = parse_save_file(android_path)
                    ts = datetime.datetime(2026, 5, 10, 14, 30, 45, 123000)
                    res = convert_android_to_pc(and_save, pc_version=pc_ver, save_timestamp=ts)
                    self.assertEqual(res.warnings, [], f"Unexpected warnings: {res.warnings}")
                    self.assertEqual(res.stats["ips_fallback"], 0)
                    self.assertEqual(len(res.raw_bytes), PC_FILE_SIZE)
                    self.assertEqual(
                        compute_checksum(res.raw_bytes),
                        struct.unpack_from("<I", res.raw_bytes, -4)[0],
                    )

                    reparsed = parse_save_bytes(res.raw_bytes)
                    self.assertEqual(reparsed.platform, "pc")
                    self.assertEqual(reparsed.pc_version, pc_ver)
                    self.assertTrue(reparsed.checksum_valid)
                    self.assertEqual(
                        reparsed.block00.version_id,
                        DEFAULT_PC_V1_VERSION_ID if pc_ver == "1.0" else DEFAULT_PC_V2_VERSION_ID,
                    )
                    self.assertEqual(reparsed.block00.save_name, expected_title)
                    self.assertEqual(reparsed.block00.system_time.year, 2026)
                    self.assertEqual(reparsed.block00.system_time.month, 5)
                    self.assertEqual(reparsed.block00.system_time.day, 10)
                    self.assertEqual(reparsed.block00.system_time.hour, 14)
                    self.assertEqual(reparsed.block00.system_time.minute, 30)
                    self.assertEqual(reparsed.block00.system_time.second, 45)
                    self.assertEqual(reparsed.block01.var_space_size, PC_VAR_SPACE_SIZE)
                    self.assertEqual(
                        reparsed.block01.main_script_size,
                        PC_V1_MAIN_SIZE if pc_ver == "1.0" else PC_V2_MAIN_SIZE,
                    )
                    self.assertEqual(reparsed.block01.on_mission_flag_offset, 1636)
                    # ms_skip must be dropped on PC
                    self.assertFalse(any(t.name.lower() == "ms_skip" for t in reparsed.block01.threads))
                    self.assertEqual(len(reparsed.block01.threads), len(and_save.block01.threads) - 1)
                    self.assertEqual(len(reparsed.block02.objects), len(and_save.block02.objects))
                    self.assertEqual(len(reparsed.radar_blips), PC_RADAR_BLIPS)
                    self.assertEqual(reparsed.gang_wars_base, and_save.gang_wars_base)

                    # Verify impexpm local remap on base.b (Mobile local[5..32] -> PC local[4..31])
                    mob_imp = [t for t in and_save.block01.threads if t.name.lower() == "impexpm"]
                    if mob_imp:
                        pc_imp = [t for t in reparsed.block01.threads if t.name.lower() == "impexpm"][0]
                        self.assertEqual(pc_imp.locals[:4], mob_imp[0].locals[:4])
                        self.assertEqual(pc_imp.locals[4:32], mob_imp[0].locals[5:33])

    @unittest.skipUnless(SAMPLE_ANDROID_V210.exists(), "Android v2.10 sample fixture not found (set GTASA_FIXTURES_DIR)")
    def test_pc_v1_to_v2_ip_shift_and_roundtrip(self):
        and_save = parse_save_file(SAMPLE_ANDROID_V210)
        pc1 = parse_save_bytes(convert_android_to_pc(and_save, pc_version="1.0").raw_bytes)
        pc2 = parse_save_bytes(convert_android_to_pc(and_save, pc_version="2.0").raw_bytes)
        shift = load_mappings()["pc_v1_to_v2_ip_shift"]

        for t1, t2 in zip(pc1.block01.threads, pc2.block01.threads):
            self.assertEqual(t1.name, t2.name)
            expected_v2 = t1.relative_ip + shift["delta"] if t1.relative_ip >= shift["threshold"] else t1.relative_ip
            self.assertEqual(t2.relative_ip, expected_v2)

        rt_v2 = parse_save_bytes(convert_pc_version(pc1, "2.0").raw_bytes)
        rt_v1 = parse_save_bytes(convert_pc_version(rt_v2, "1.0").raw_bytes)
        self.assertEqual([t.relative_ip for t in rt_v1.block01.threads], [t.relative_ip for t in pc1.block01.threads])


class TestRoundTrips(unittest.TestCase):
    @unittest.skipUnless(ALL_PC_FIXTURES, "PC save fixtures not found (set GTASA_USER_SAVES_DIR)")
    def test_roundtrip_pc_to_android_to_pc_lossless(self):
        m = load_mappings()
        for save_path in ALL_PC_FIXTURES:
            with self.subTest(save=save_path.name):
                orig = parse_save_file(save_path)
                mob = parse_save_bytes(convert_pc_to_android(orig, android_layout="2.10").raw_bytes)
                rt = parse_save_bytes(convert_android_to_pc(mob, pc_version="1.0").raw_bytes)

                self.assertTrue(rt.checksum_valid)
                self.assertEqual(rt.block00.common_middle, orig.block00.common_middle)
                self.assertEqual(rt.block00.ciney_cam_help, orig.block00.ciney_cam_help)
                self.assertEqual(rt.block00.waypoint_blip, orig.block00.waypoint_blip)
                self.assertEqual(rt.block00.quit_enter_car_help, orig.block00.quit_enter_car_help)
                self.assertEqual(rt.block00.taxi_nitro_cheat, orig.block00.taxi_nitro_cheat)
                self.assertEqual(rt.block00.pimp_cheat, orig.block00.pimp_cheat)
                self.assertEqual(rt.block00.save_name.lower(), orig.block00.save_name.lower())

                # Every single one of the 10,893 mapped PC global cells MUST round-trip bit-for-bit
                checked_cells = 0
                for pc_start, pc_end, _ in m["global_segments"]:
                    for off in range(pc_start, pc_end + 1, 4):
                        self.assertEqual(
                            rt.block01.script_space[off : off + 4],
                            orig.block01.script_space[off : off + 4],
                            f"Global mismatch at PC offset 0x{off:x}",
                        )
                        checked_cells += 1
                self.assertEqual(checked_cells, 10_893)

                # Fixed middle & every single thread
                self.assertEqual(rt.block01.fixed_middle, orig.block01.fixed_middle)
                self.assertEqual(len(rt.block01.threads), len(orig.block01.threads))
                for t_orig, t_rt in zip(orig.block01.threads, rt.block01.threads):
                    self.assertEqual(t_rt.name, t_orig.name)
                    self.assertEqual(t_rt.handle, t_orig.handle)
                    self.assertEqual(t_rt.relative_ip, t_orig.relative_ip)
                    self.assertEqual(t_rt.stack_depth, t_orig.stack_depth)
                    self.assertEqual(
                        t_rt.relative_return_stack[: t_orig.stack_depth],
                        t_orig.relative_return_stack[: t_orig.stack_depth],
                    )
                    self.assertEqual(
                        t_rt.relative_return_stack[t_orig.stack_depth :],
                        [0] * (8 - t_orig.stack_depth),
                    )
                    self.assertEqual(t_rt.locals, t_orig.locals)
                    self.assertEqual(t_rt.timers, t_orig.timers)
                    self.assertEqual(t_rt.flags_tail, t_orig.flags_tail)

                # Player ped & all objects
                self.assertEqual(len(rt.block02.peds), len(orig.block02.peds))
                p0, p1 = orig.block02.peds[0], rt.block02.peds[0]
                self.assertEqual(p1.pos, p0.pos)
                self.assertEqual(p1.health, p0.health)
                self.assertEqual(p1.armor, p0.armor)
                self.assertEqual(p1.weapons_raw, p0.weapons_raw)
                self.assertEqual(p1.player_ext_base, p0.player_ext_base)
                self.assertEqual(len(rt.block02.objects), len(orig.block02.objects))
                for o0, o1 in zip(orig.block02.objects, rt.block02.objects):
                    self.assertEqual(o1.handle, o0.handle)
                    self.assertEqual(o1.model_id, o0.model_id)
                    self.assertEqual(o1.head_32, o0.head_32)
                    self.assertEqual(o1.entity_flags_lo, o0.entity_flags_lo)
                    self.assertEqual(o1.object_flags, o0.object_flags)
                    self.assertEqual(o1.created_by, o0.created_by)
                    self.assertEqual(o1.col_damage_effect, o0.col_damage_effect)
                    self.assertEqual(o1.stored_col_damage_effect, o0.stored_col_damage_effect)
                    self.assertEqual(o1.physical_flags, o0.physical_flags)

                self.assertEqual(rt.radar_blips, orig.radar_blips)
                self.assertEqual(rt.gang_wars_base, orig.gang_wars_base)
                for blk in PASSTHROUGH_BLOCKS:
                    self.assertEqual(rt.raw_blocks[blk], orig.raw_blocks[blk])

    @unittest.skipUnless(SAMPLE_ANDROID_V210.exists(), "Android v2.10 sample fixture not found (set GTASA_FIXTURES_DIR)")
    def test_roundtrip_android_to_pc_to_android_lossless(self):
        orig = parse_save_file(SAMPLE_ANDROID_V210)
        pc = parse_save_bytes(convert_android_to_pc(orig, pc_version="1.0").raw_bytes)
        rt = parse_save_bytes(convert_pc_to_android(pc, android_layout="2.10").raw_bytes)

        self.assertTrue(rt.checksum_valid)
        self.assertEqual(rt.block00.save_name, orig.block00.save_name)  # RACE21 -> Military Service -> RACE21
        self.assertEqual(rt.block00.common_middle, orig.block00.common_middle)

        m = load_mappings()
        for pc_start, pc_end, delta in m["global_segments"]:
            mob_start = pc_start + delta
            length = pc_end - pc_start + 4
            self.assertEqual(
                rt.block01.script_space[mob_start : mob_start + length],
                orig.block01.script_space[mob_start : mob_start + length],
            )
        for off, val in m["mobile_startup_globals"]:
            self.assertEqual(struct.unpack_from("<i", rt.block01.script_space, off)[0], val)

        orig_by_name = {t.name: t for t in orig.block01.threads}
        rt_by_name = {t.name: t for t in rt.block01.threads}
        self.assertEqual(set(orig_by_name), set(rt_by_name))
        for nm, t0 in orig_by_name.items():
            t1 = rt_by_name[nm]
            self.assertEqual(t1.relative_ip, t0.relative_ip)
            if nm == "impexpm":
                self.assertEqual(t1.locals[:33], t0.locals[:33])
            elif nm != "ms_skip":
                self.assertEqual(t1.locals[:32], t0.locals[:32])

        self.assertEqual(len(rt.block02.objects), len(orig.block02.objects))
        self.assertEqual(rt.gang_wars_base, orig.gang_wars_base)
        for blk in PASSTHROUGH_BLOCKS:
            self.assertEqual(rt.raw_blocks[blk], orig.raw_blocks[blk])


class TestErrorsAndEdgeCases(unittest.TestCase):
    @unittest.skipUnless(SAMPLE_ANDROID_V210.exists(), "Android v2.10 sample fixture not found (set GTASA_FIXTURES_DIR)")
    def test_reject_android_checkpoint_or_mission_save_to_pc(self):
        base = parse_save_file(SAMPLE_ANDROID_V210)

        odd = copy.deepcopy(base)
        odd.block01.is_odd_job = 1
        with self.assertRaisesRegex(ConversionError, "mid-mission / checkpoint"):
            convert_android_to_pc(odd)

        chk = copy.deepcopy(base)
        chk.block02.is_mission_save = True
        with self.assertRaisesRegex(ConversionError, "mid-mission / checkpoint"):
            convert_android_to_pc(chk)

        mis = copy.deepcopy(base)
        mis.block01.threads[0].handle |= 0x8000
        with self.assertRaisesRegex(ConversionError, "mid-mission / checkpoint"):
            convert_android_to_pc(mis)

    def test_reject_corrupted_or_modded_files(self):
        with self.assertRaises(SaveFormatError):
            parse_save_bytes(b"NOT_A_SAVE" * 100)
        with self.assertRaises(SaveFormatError):
            parse_save_bytes(b"BLOCK" + b"\x00" * 100)

        if USER_PC_SAVES:
            pc = parse_save_file(USER_PC_SAVES[0])
            pc.block01.script_space = pc.block01.script_space + b"\x00" * 16
            with self.assertRaisesRegex(ConversionError, "Non-standard PC ScriptSpace"):
                convert_pc_to_android(pc)

    @unittest.skipUnless(SAMPLE_ANDROID_V108.exists(), "Android v1.08 sample fixture not found (set GTASA_FIXTURES_DIR)")
    def test_android_layout_switch_108_to_210(self):
        res = convert_save_bytes(SAMPLE_ANDROID_V108.read_bytes(), target="android", android_layout="2.10")
        out = parse_save_bytes(res.raw_bytes)
        self.assertEqual(out.platform, "android")
        self.assertEqual(out.android_layout, "2.10")
        self.assertTrue(out.checksum_valid)


class TestCliEndToEnd(unittest.TestCase):
    @unittest.skipUnless(USER_PC_SAVES, "PC save fixtures not found (set GTASA_USER_SAVES_DIR)")
    def test_cli_inspect_convert_verify_batch(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            # inspect --json
            r = subprocess.run(
                [str(CLI_BIN), "inspect", "--json", str(USER_PC_SAVES[0])],
                capture_output=True,
                text=True,
                check=True,
            )
            info = json.loads(r.stdout)
            self.assertEqual(info["platform"], "pc")
            self.assertTrue(info["checksum_valid"])
            self.assertEqual(info["last_mission_key"], "SCRA_1")

            # convert single file (auto-flip PC -> Android)
            out_and = tmp_path / "GTASAsf1.b"
            subprocess.run(
                [str(CLI_BIN), "convert", str(USER_PC_SAVES[0]), str(out_and), "-v"],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(out_and.stat().st_size, ANDROID_DEFAULT_FILE_SIZE)

            # convert back (auto-flip Android -> PC)
            out_pc = tmp_path / "GTASAsf1_rt.b"
            subprocess.run(
                [str(CLI_BIN), "convert", str(out_and), str(out_pc)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(out_pc.stat().st_size, PC_FILE_SIZE)

            # verify both outputs
            r_ver = subprocess.run(
                [str(CLI_BIN), "verify", str(out_and), str(out_pc)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(r_ver.stdout.count("[OK"), 2)

            # batch convert all 5 user saves -> Android
            batch_dir = tmp_path / "batch_android"
            r_batch = subprocess.run(
                [str(CLI_BIN), "batch", str(USER_SAVES_DIR), str(batch_dir), "--to", "android"],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("5 converted, 0 skipped/failed", r_batch.stdout)
            self.assertEqual(len(list(batch_dir.glob("GTASAsf*.b"))), 5)


if __name__ == "__main__":
    unittest.main()
