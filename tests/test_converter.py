"""Comprehensive tests for bidirectional GTA:SA save conversion (Classic PC <-> Classic Android <-> Definitive Edition).

Uses Python's built-in `unittest` so the entire project + test suite has zero external
dependencies (`python3 -m unittest discover -s tests -v`), while remaining 100%
compatible with `pytest`.
"""
from __future__ import annotations

import copy
import datetime
import hashlib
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
    DE_MAGIC,
    DE_MAIN_SIZE_R33,
    DE_MAIN_SIZE_R41,
    DE_REVISION_33,
    DE_REVISION_41,
    DE_VAR_SPACE_SIZE_R33,
    DE_VAR_SPACE_SIZE_R41,
    DE_VERSION_ID_R33,
    DE_VERSION_ID_R41,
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
    convert_android_to_de,
    convert_android_to_pc,
    convert_de_revision,
    convert_de_to_android,
    convert_de_to_pc,
    convert_pc_to_android,
    convert_pc_to_de,
    convert_pc_version,
    convert_save_bytes,
    load_mappings,
)
from gtasa_save_converter.de_container import (
    apply_de_seal,
    compress_ue_metadata,
    compute_de_seal,
    datetime_to_fdatetime,
    decompress_ue_metadata,
    detect_de_seal,
    fdatetime_to_datetime,
    load_bundled_de_metadata,
    parse_de_symbol_table,
)
from gtasa_save_converter.parser import SaveFormatError, compute_checksum, parse_save_bytes, parse_save_file
from gtasa_save_converter.serializer import serialize_save_bytes

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CLI_BIN = PROJECT_ROOT / "bin" / "gtasa-convert"
USER_SAVES_DIR = Path(
    os.environ.get("GTASA_USER_SAVES_DIR", PROJECT_ROOT.parent.parent / "resources" / "GTA San Andreas User Files")
)
FIXTURES_DIR = Path(os.environ.get("GTASA_FIXTURES_DIR", PROJECT_ROOT / "fixtures"))
DE_FIXTURES_DIR = Path(os.environ.get("GTASA_DE_FIXTURES_DIR", PROJECT_ROOT / "fixtures" / "de"))

USER_PC_SAVES = sorted(USER_SAVES_DIR.glob("GTASAsf*.b")) if USER_SAVES_DIR.exists() else []
SAMPLE_PC_SAVE = FIXTURES_DIR / "samples" / "valid_pc_save.b"
SAMPLE_ANDROID_V210 = FIXTURES_DIR / "savelab" / "savefiles" / "base.b"
SAMPLE_ANDROID_V108 = FIXTURES_DIR / "samples" / "valid_android_save.b"
ALL_PC_FIXTURES = USER_PC_SAVES + ([SAMPLE_PC_SAVE] if SAMPLE_PC_SAVE.exists() else [])
HAS_ANDROID_SAMPLES = SAMPLE_ANDROID_V210.exists() and SAMPLE_ANDROID_V108.exists()

DE_SF3 = DE_FIXTURES_DIR / "GTASAsf3.sav"
DE_SF4 = DE_FIXTURES_DIR / "GTASAsf4.sav"
DE_R41_AUTO = DE_FIXTURES_DIR / "clokyyyy" / "GTASA-revision41.sav"
DE_R33_SF1 = DE_FIXTURES_DIR / "clokyyyy" / "GTASAsf1.sav"
HAS_DE_SAMPLES = all(p.exists() for p in (DE_SF3, DE_SF4, DE_R41_AUTO, DE_R33_SF1))

PASSTHROUGH_BLOCKS = (3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 24, 25, 26, 27)
DE_PASSTHROUGH_BLOCKS = (3, 4, 5, 6, 8, 10, 11, 12, 15, 16, 17, 18, 19, 20, 21, 22, 24, 25, 26, 27)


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


class TestDeContainerAndParsing(unittest.TestCase):
    def test_de_seal_variants_and_tamper_detection(self):
        payload = bytearray(DE_MAGIC + struct.pack("<I", 41) + b"\x00" * 16 + b"SAMPLE_DE_BODY" * 20)
        seal_inv = apply_de_seal(payload, "inverted")
        self.assertEqual(detect_de_seal(payload), "inverted")
        self.assertEqual(seal_inv, compute_de_seal(payload, "inverted"))

        apply_de_seal(payload, "plain")
        self.assertEqual(detect_de_seal(payload), "plain")

        # Flipping any byte past offset 24 invalidates the seal
        payload[-1] ^= 0x01
        self.assertIsNone(detect_de_seal(payload))

    def test_fdatetime_roundtrip(self):
        dt = datetime.datetime(2026, 8, 15, 18, 42, 31, tzinfo=datetime.timezone.utc)
        ticks = datetime_to_fdatetime(dt)
        rt = fdatetime_to_datetime(ticks)
        self.assertEqual(rt, dt)

    def test_ue_metadata_compress_decompress_roundtrip(self):
        sample = "//Globalvariables V2 2\nMAIN,PLAYER1,1,0,3,0\nMAIN,SCPLAYER,1,4,3,0\n//EndGlobalvariables\n" * 400
        blob = compress_ue_metadata(sample, chunk_size=4096)
        self.assertEqual(decompress_ue_metadata(blob), sample)

    def test_bundled_de_metadata_r41_and_r33_integrity(self):
        r41_raw = load_bundled_de_metadata(DE_REVISION_41)
        self.assertEqual(
            hashlib.sha256(r41_raw).hexdigest(),
            "a6dbbf7fa392693e343a4980743d36b08e501ee9c103b98a1773575236be1e51",
        )
        sym41 = parse_de_symbol_table(decompress_ue_metadata(r41_raw), DE_VAR_SPACE_SIZE_R41, DE_MAIN_SIZE_R41)
        self.assertEqual(sym41.global_count, 3652)
        self.assertEqual(sym41.sync_point_count, 13289)
        self.assertEqual(sym41.globals_by_key[("MAIN", "FLAG_PLAYER_ON_MISSION")][0], 0x668)

        r33_raw = load_bundled_de_metadata(DE_REVISION_33)
        sym33 = parse_de_symbol_table(decompress_ue_metadata(r33_raw), DE_VAR_SPACE_SIZE_R33, DE_MAIN_SIZE_R33)
        self.assertEqual(sym33.global_count, 3641)
        self.assertEqual(sym33.globals_by_key[("MAIN", "FLAG_PLAYER_ON_MISSION")][0], 0x668)

    def test_reject_gta3_and_vice_city_de_saves(self):
        for rev, expected_name in ((12, "GTA III"), (16, "GTA III"), (15, "Vice City")):
            fake = DE_MAGIC + struct.pack("<I", rev) + b"\x00" * 80
            with self.assertRaisesRegex(SaveFormatError, expected_name):
                parse_save_bytes(fake)

    @unittest.skipUnless(HAS_DE_SAMPLES, "DE save fixtures not found (set GTASA_DE_FIXTURES_DIR)")
    def test_parse_and_bit_exact_roundtrip_all_de_saves(self):
        cases = [
            (DE_SF3, 41, "inverted", "RIOT_4", 4_071_035, 33, 76, False),
            (DE_SF4, 41, "inverted", "RACE16", 2_884_118, 35, 77, False),
            (DE_R41_AUTO, 41, "inverted", "ZERO_4", 1_147_035, 30, 0, True),
            (DE_R33_SF1, 33, "plain", "HEIST_9", 5_015_918, 33, 80, False),
        ]
        for path, rev, seal_var, key, money, n_thr, n_obj, is_auto in cases:
            with self.subTest(save=path.name):
                raw = path.read_bytes()
                save = parse_save_bytes(raw)
                self.assertEqual(save.platform, "de")
                self.assertEqual(save.de_revision, rev)
                self.assertEqual(save.de_seal_variant, seal_var)
                self.assertTrue(save.checksum_valid)
                self.assertEqual(save.block00.save_name, key)
                self.assertEqual(save.last_mission_key, key)
                self.assertEqual(save.money, money)
                self.assertEqual(len(save.block01.threads), n_thr)
                self.assertEqual(len(save.block02.objects), n_obj)
                self.assertEqual(save.block02.de_is_autosave_pool, is_auto)
                # Exact bit-for-bit re-serialization including MD5 seal!
                self.assertEqual(serialize_save_bytes(save), raw)

    @unittest.skipUnless(HAS_DE_SAMPLES, "DE save fixtures not found (set GTASA_DE_FIXTURES_DIR)")
    def test_corrupted_de_seal_flagged(self):
        corrupted = bytearray(DE_SF3.read_bytes())
        corrupted[10] ^= 0x55
        parsed = parse_save_bytes(bytes(corrupted))
        self.assertFalse(parsed.checksum_valid)
        self.assertFalse(parsed.de_seal_valid)


class TestDeConversions(unittest.TestCase):
    @unittest.skipUnless(HAS_DE_SAMPLES, "DE save fixtures not found (set GTASA_DE_FIXTURES_DIR)")
    def test_de_rev41_to_android_and_pc_and_back_to_de(self):
        m = load_mappings()
        cases = [
            (DE_SF3, "RIOT_4", "End Of The Line"),
            (DE_SF4, "RACE16", "Dam Rider"),
        ]
        for path, expected_key, expected_pc_title in cases:
            with self.subTest(save=path.name):
                orig = parse_save_file(path)

                # DE rev 41 -> Classic Android v2.10
                res_and = convert_de_to_android(orig, android_layout="2.10")
                self.assertEqual(res_and.stats["ips_fallback"], 0)
                mob = parse_save_bytes(res_and.raw_bytes)
                self.assertEqual(mob.platform, "android")
                self.assertTrue(mob.checksum_valid)
                self.assertEqual(mob.block00.save_name, expected_key)
                self.assertEqual(mob.money, orig.money)
                self.assertEqual(len(mob.block02.objects), len(orig.block02.objects))
                for blk in DE_PASSTHROUGH_BLOCKS:
                    self.assertEqual(mob.raw_blocks[blk], orig.raw_blocks[blk], f"Block {blk} differed")

                # DE rev 41 -> Classic PC v1.0
                res_pc = convert_de_to_pc(orig, pc_version="1.0")
                self.assertEqual(res_pc.stats["ips_fallback"], 0)
                pc = parse_save_bytes(res_pc.raw_bytes)
                self.assertEqual(pc.platform, "pc")
                self.assertEqual(pc.pc_version, "1.0")
                self.assertTrue(pc.checksum_valid)
                self.assertEqual(pc.file_size, PC_FILE_SIZE)
                self.assertEqual(pc.block00.save_name, expected_pc_title)
                self.assertEqual(pc.money, orig.money)
                self.assertFalse(any(t.name.lower() == "ms_skip" for t in pc.block01.threads))

                # Classic Android -> back to DE rev 41 (round-trip!)
                res_rt = convert_android_to_de(mob, de_revision=DE_REVISION_41)
                self.assertEqual(res_rt.stats["ips_fallback"], 0)
                rt = parse_save_bytes(res_rt.raw_bytes)
                self.assertEqual(rt.platform, "de")
                self.assertEqual(rt.de_revision, DE_REVISION_41)
                self.assertEqual(rt.de_seal_variant, "inverted")
                self.assertTrue(rt.checksum_valid)
                self.assertEqual(rt.money, orig.money)
                self.assertEqual(rt.block00.save_name, orig.block00.save_name)
                self.assertEqual(rt.block00.game_time_ms, orig.block00.game_time_ms)
                self.assertEqual(len(rt.block02.objects), len(orig.block02.objects))
                self.assertEqual(
                    [(t.name, t.relative_ip) for t in rt.block01.threads],
                    [(t.name, t.relative_ip) for t in orig.block01.threads],
                )
                for mob_start, mob_end, delta in m["global_mob_to_de41_segments"]:
                    # Skip ms_skip timer/static table which is refreshed from game_time_ms/overrides
                    if 0x1798 <= mob_start <= 0x2CE0:
                        continue
                    de_start = mob_start + delta
                    length = mob_end - mob_start + 4
                    self.assertEqual(
                        rt.block01.script_space[de_start : de_start + length],
                        orig.block01.script_space[de_start : de_start + length],
                    )
                for blk in DE_PASSTHROUGH_BLOCKS:
                    self.assertEqual(rt.raw_blocks[blk], orig.raw_blocks[blk])

    @unittest.skipUnless(HAS_DE_SAMPLES, "DE save fixtures not found (set GTASA_DE_FIXTURES_DIR)")
    def test_de_rev33_to_rev41_and_back_lossless(self):
        m = load_mappings()
        orig33 = parse_save_file(DE_R33_SF1)
        sf3_41 = parse_save_file(DE_SF3)
        sf3_ips = {t.name.lower(): t.relative_ip for t in sf3_41.block01.threads}

        # rev 33 -> rev 41
        res41 = convert_de_revision(orig33, target_revision=DE_REVISION_41)
        self.assertEqual(res41.warnings, [])
        conv41 = parse_save_bytes(res41.raw_bytes)
        self.assertEqual(conv41.de_revision, DE_REVISION_41)
        self.assertEqual(conv41.de_seal_variant, "inverted")
        self.assertTrue(conv41.checksum_valid)
        self.assertTrue(conv41.de_has_searchlights)
        self.assertEqual(conv41.block00.version_id, DE_VERSION_ID_R41)
        self.assertEqual(conv41.block01.var_space_size, DE_VAR_SPACE_SIZE_R41)
        self.assertEqual(conv41.block01.main_script_size, DE_MAIN_SIZE_R41)

        # Every single one of the 33 threads in sf1 must match sf3's EXACT rev 41 saved IP!
        for thr in conv41.block01.threads:
            if thr.name.lower() in sf3_ips:
                self.assertEqual(thr.relative_ip, sf3_ips[thr.name.lower()], f"IP mismatch for {thr.name}")

        # rev 41 -> back to rev 33
        res33_rt = convert_de_revision(conv41, target_revision=DE_REVISION_33)
        self.assertEqual(res33_rt.warnings, [])
        rt33 = parse_save_bytes(res33_rt.raw_bytes)
        self.assertEqual(rt33.de_revision, DE_REVISION_33)
        self.assertEqual(rt33.de_seal_variant, "plain")
        self.assertTrue(rt33.checksum_valid)
        self.assertFalse(rt33.de_has_searchlights)
        self.assertEqual(rt33.block00.version_id, DE_VERSION_ID_R33)
        self.assertEqual(
            [(t.name, t.relative_ip) for t in rt33.block01.threads],
            [(t.name, t.relative_ip) for t in orig33.block01.threads],
        )
        for s33, e33, _ in m["global_de33_to_de41_segments"]:
            length = e33 - s33 + 4
            self.assertEqual(
                rt33.block01.script_space[s33 : s33 + length],
                orig33.block01.script_space[s33 : s33 + length],
            )
        for blk in DE_PASSTHROUGH_BLOCKS:
            self.assertEqual(rt33.raw_blocks[blk], orig33.raw_blocks[blk])

    @unittest.skipUnless(ALL_PC_FIXTURES, "PC save fixtures not found (set GTASA_USER_SAVES_DIR)")
    def test_classic_pc_to_de_r41_and_r33_and_back_to_pc(self):
        m = load_mappings()
        for rev in (DE_REVISION_41, DE_REVISION_33):
            for save_path in ALL_PC_FIXTURES:
                with self.subTest(save=save_path.name, rev=rev):
                    orig_pc = parse_save_file(save_path)
                    res_de = convert_pc_to_de(orig_pc, de_revision=rev)
                    self.assertEqual(res_de.warnings, [])
                    self.assertEqual(res_de.stats["ips_fallback"], 0)
                    de_save = parse_save_bytes(res_de.raw_bytes)
                    self.assertEqual(de_save.platform, "de")
                    self.assertEqual(de_save.de_revision, rev)
                    self.assertEqual(de_save.de_seal_variant, "inverted" if rev == 41 else "plain")
                    self.assertTrue(de_save.checksum_valid)
                    self.assertEqual(de_save.money, orig_pc.money)
                    self.assertEqual(de_save.block00.save_name, orig_pc.last_mission_key)
                    self.assertEqual(len(de_save.block02.objects), len(orig_pc.block02.objects))

                    # Round-trip DE -> Classic PC v1.0!
                    res_pc_rt = convert_de_to_pc(de_save, pc_version="1.0")
                    self.assertEqual(res_pc_rt.warnings, [])
                    self.assertEqual(res_pc_rt.stats["ips_fallback"], 0)
                    rt_pc = parse_save_bytes(res_pc_rt.raw_bytes)
                    self.assertTrue(rt_pc.checksum_valid)
                    self.assertEqual(rt_pc.money, orig_pc.money)
                    self.assertEqual(rt_pc.block00.save_name.lower(), orig_pc.block00.save_name.lower())
                    self.assertEqual(
                        [(t.name, t.relative_ip, t.locals) for t in rt_pc.block01.threads],
                        [(t.name, t.relative_ip, t.locals) for t in orig_pc.block01.threads],
                    )
                    # Verify 100% of PC global cells that exist in DE round-trip bit-for-bit!
                    de_segs = m["global_mob_to_de41_segments"] if rev == DE_REVISION_41 else m["global_mob_to_de33_segments"]
                    mob_in_de = {off for ms, me, _ in de_segs for off in range(ms, me + 1, 4)}
                    checked_cells = 0
                    for pc_start, pc_end, delta in m["global_segments"]:
                        for off in range(pc_start, pc_end + 1, 4):
                            if (off + delta) not in mob_in_de:
                                continue
                            self.assertEqual(
                                rt_pc.block01.script_space[off : off + 4],
                                orig_pc.block01.script_space[off : off + 4],
                                f"PC global mismatch at 0x{off:x}",
                            )
                            checked_cells += 1
                    self.assertGreaterEqual(checked_cells, 10_880)
                    for blk in PASSTHROUGH_BLOCKS:
                        self.assertEqual(rt_pc.raw_blocks[blk], orig_pc.raw_blocks[blk])

    @unittest.skipUnless(HAS_ANDROID_SAMPLES, "Android sample fixtures not found (set GTASA_FIXTURES_DIR)")
    def test_classic_android_to_de_r41_and_back_to_android(self):
        for path in (SAMPLE_ANDROID_V210, SAMPLE_ANDROID_V108):
            with self.subTest(save=path.name):
                orig = parse_save_file(path)
                res_de = convert_android_to_de(orig, de_revision=DE_REVISION_41)
                self.assertEqual(res_de.warnings, [])
                self.assertEqual(res_de.stats["ips_fallback"], 0)
                de_save = parse_save_bytes(res_de.raw_bytes)
                self.assertTrue(de_save.checksum_valid)
                self.assertEqual(de_save.money, orig.money)

                res_rt = convert_de_to_android(de_save, android_layout=orig.android_layout or "2.10")
                self.assertEqual(res_rt.warnings, [])
                self.assertEqual(res_rt.stats["ips_fallback"], 0)
                rt = parse_save_bytes(res_rt.raw_bytes)
                self.assertTrue(rt.checksum_valid)
                self.assertEqual(rt.block00.save_name, orig.block00.save_name)
                self.assertEqual(
                    [(t.name, t.relative_ip) for t in rt.block01.threads],
                    [(t.name, t.relative_ip) for t in orig.block01.threads],
                )

    @unittest.skipUnless(
        HAS_DE_SAMPLES and bool(ALL_PC_FIXTURES),
        "DE + PC fixtures required (set GTASA_DE_FIXTURES_DIR & GTASA_USER_SAVES_DIR)",
    )
    def test_de_template_adaptation_including_synthetic_future_revision(self):
        pc_save = parse_save_file(ALL_PC_FIXTURES[0])

        # 1. Adapt using real rev 33 save as template
        res_t33 = convert_pc_to_de(pc_save, de_template=DE_R33_SF1)
        out_t33 = parse_save_bytes(res_t33.raw_bytes)
        self.assertEqual(out_t33.de_revision, DE_REVISION_33)
        self.assertEqual(out_t33.de_seal_variant, "plain")
        self.assertTrue(out_t33.checksum_valid)

        # 2. Construct a synthetic future rev 42 DE template (shifted +16B varSpace and +100B mainSize)
        #    to verify dynamic symbol-table & label-anchor remapping for unseen DE builds!
        base41 = parse_save_file(DE_SF3)
        synth42 = copy.deepcopy(base41)
        synth42.de_revision = 42
        synth42.block01.var_space_size = DE_VAR_SPACE_SIZE_R41 + 16
        synth42.block01.script_space = base41.block01.script_space + b"\x00" * 16
        synth42.block01.main_script_size = DE_MAIN_SIZE_R41 + 100
        meta41_text = decompress_ue_metadata(base41.de_metadata_raw)
        # Shift every //Globalvariables index >= 2000 by +16 and every //Labels MAIN addr >= 80000 by +100
        shifted_lines = []
        sec = None
        for line in meta41_text.splitlines():
            if line.startswith("//Globalvariables"):
                sec = "G"
            elif line.startswith("//EndGlobalvariables"):
                sec = None
            elif line.startswith("//Labels"):
                sec = "L"
            elif line.startswith("//EndLabels"):
                sec = None
            elif sec == "G" and not line.startswith("//"):
                parts = line.split(",")
                if len(parts) >= 5 and parts[3].isdigit():
                    idx = int(parts[3])
                    if idx >= 2000:
                        parts[3] = str(idx + 16)
                        line = ",".join(parts)
            elif sec == "L" and not line.startswith("//"):
                parts = line.split(",")
                if len(parts) == 3 and parts[2].isdigit():
                    addr = int(parts[2])
                    if 80000 <= addr < DE_MAIN_SIZE_R41:
                        parts[2] = str(addr + 100)
                        line = ",".join(parts)
            shifted_lines.append(line)
        synth42.de_metadata_raw = compress_ue_metadata("\n".join(shifted_lines) + "\n")
        synth42_bytes = serialize_save_bytes(synth42)
        synth42_parsed = parse_save_bytes(synth42_bytes)
        self.assertTrue(synth42_parsed.checksum_valid)

        # Convert Classic PC -> synthetic rev 42 via --de-template, then rev 42 -> Classic PC!
        res42 = convert_pc_to_de(pc_save, de_template=synth42_parsed)
        out42 = parse_save_bytes(res42.raw_bytes)
        self.assertEqual(out42.de_revision, 42)
        self.assertEqual(out42.block01.var_space_size, DE_VAR_SPACE_SIZE_R41 + 16)
        self.assertTrue(out42.checksum_valid)

        rt_pc = parse_save_bytes(convert_de_to_pc(out42, pc_version="1.0").raw_bytes)
        self.assertTrue(rt_pc.checksum_valid)
        self.assertEqual(rt_pc.money, pc_save.money)
        self.assertEqual(
            [(t.name, t.relative_ip) for t in rt_pc.block01.threads],
            [(t.name, t.relative_ip) for t in pc_save.block01.threads],
        )

    @unittest.skipUnless(HAS_DE_SAMPLES, "DE save fixtures not found (set GTASA_DE_FIXTURES_DIR)")
    def test_de_autosave_rejected_for_classic_but_reseals_losslessly(self):
        auto = parse_save_file(DE_R41_AUTO)
        self.assertTrue(auto.block02.de_is_autosave_pool)
        with self.assertRaisesRegex(ConversionError, "autosave"):
            convert_de_to_pc(auto)
        with self.assertRaisesRegex(ConversionError, "autosave"):
            convert_de_to_android(auto)
        with self.assertRaisesRegex(ConversionError, "autosave"):
            convert_de_revision(auto, target_revision=DE_REVISION_33)

        # Same-revision re-seal succeeds bit-identically!
        res_same = convert_de_revision(auto, target_revision=DE_REVISION_41)
        self.assertEqual(res_same.raw_bytes, DE_R41_AUTO.read_bytes())


class TestDeCliEndToEnd(unittest.TestCase):
    @unittest.skipUnless(
        HAS_DE_SAMPLES and bool(USER_PC_SAVES),
        "DE + PC fixtures required (set GTASA_DE_FIXTURES_DIR & GTASA_USER_SAVES_DIR)",
    )
    def test_cli_de_inspect_verify_convert_batch(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            # inspect --json on DE rev 41 save
            r = subprocess.run(
                [str(CLI_BIN), "inspect", "--json", str(DE_SF3)],
                capture_output=True,
                text=True,
                check=True,
            )
            info = json.loads(r.stdout)
            self.assertEqual(info["platform"], "de")
            self.assertEqual(info["de_revision"], 41)
            self.assertEqual(info["de_seal_variant"], "inverted")
            self.assertTrue(info["checksum_valid"])
            self.assertEqual(info["money"], 4_071_035)
            self.assertEqual(info["de_metadata_symbols"]["globals"], 3652)

            # verify valid DE saves
            r_ver = subprocess.run(
                [str(CLI_BIN), "verify", str(DE_SF3), str(DE_R33_SF1)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(r_ver.stdout.count("[OK"), 2)

            # verify detects tampered DE seal with non-zero exit code
            bad_de = tmp_path / "bad.sav"
            raw_bad = bytearray(DE_SF3.read_bytes())
            raw_bad[12] ^= 0xFF
            bad_de.write_bytes(raw_bad)
            r_bad = subprocess.run([str(CLI_BIN), "verify", str(bad_de)], capture_output=True, text=True)
            self.assertNotEqual(r_bad.returncode, 0)
            self.assertIn("BAD_SEAL", r_bad.stdout)

            # convert PC -> DE rev 41 -> Classic PC via CLI
            out_de = tmp_path / "GTASAsf1.sav"
            subprocess.run(
                [str(CLI_BIN), "convert", str(USER_PC_SAVES[0]), str(out_de), "--to", "de", "-v"],
                capture_output=True,
                text=True,
                check=True,
            )
            out_pc = tmp_path / "GTASAsf1_rt.b"
            subprocess.run(
                [str(CLI_BIN), "convert", str(out_de), str(out_pc), "--to", "pc"],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(out_pc.stat().st_size, PC_FILE_SIZE)

            # batch convert all 5 PC saves -> DE Switch extensionless files!
            switch_dir = tmp_path / "switch_out"
            r_batch = subprocess.run(
                [
                    str(CLI_BIN),
                    "batch",
                    str(USER_SAVES_DIR),
                    str(switch_dir),
                    "--to",
                    "de",
                    "--de-extension",
                    "none",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("5 converted, 0 skipped/failed", r_batch.stdout)
            switch_files = sorted(switch_dir.iterdir())
            self.assertEqual([f.name for f in switch_files], [f"GTASAsf{i}" for i in range(1, 6)])

            # batch auto-detect extensionless Switch saves -> Classic Android .b!
            and_dir = tmp_path / "android_out"
            r_batch2 = subprocess.run(
                [str(CLI_BIN), "batch", str(switch_dir), str(and_dir), "--to", "android"],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("5 converted, 0 skipped/failed", r_batch2.stdout)
            self.assertEqual([f.name for f in sorted(and_dir.iterdir())], [f"GTASAsf{i}.b" for i in range(1, 6)])


if __name__ == "__main__":
    unittest.main()
