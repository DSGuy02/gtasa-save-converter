"""Exact binary serializer for GTA: San Andreas save files (Classic PC, Android & Definitive Edition)."""
from __future__ import annotations

import struct
from pathlib import Path

from .constants import (
    ANDROID_BLOCK0_BODY_SIZE,
    ANDROID_DEFAULT_FILE_SIZE,
    ANDROID_GANGWARS_BODY_SIZE,
    ANDROID_OBJECT_BODY_SIZE,
    ANDROID_PED_BODY_SIZE,
    ANDROID_PLAYER_EXT_BODY_SIZE,
    ANDROID_POSTEFFECTS_BODY_SIZE,
    ANDROID_RADAR_BLIPS_V4,
    ANDROID_WORK_BUFFER,
    BLOCK_TAG,
    CLASSIC_STATS_BODY_SIZE,
    DE_GANGWARS_BODY_SIZE,
    DE_GANGWARS_TAIL_SIZE,
    DE_MAGIC,
    DE_OBJECT_BODY_SIZE,
    DE_OBJECT_TAIL_SIZE,
    DE_PED_BODY_SIZE,
    DE_PED_TAIL_SIZE,
    DE_POOLS_GAP_SIZE,
    DE_REVISION_41,
    DE_SIMPLE_VARS_BODY_SIZE,
    DEFAULT_ANDROID_PREFS,
    PC_BLOCK0_BODY_SIZE,
    PC_FILE_SIZE,
    PC_GANGWARS_BODY_SIZE,
    PC_OBJECT_BODY_SIZE,
    PC_PED_BODY_SIZE,
    PC_PLAYER_EXT_BODY_SIZE,
    PC_RADAR_BLIPS,
    RADAR_BLIP_SIZE,
)
from .de_container import (
    apply_de_seal,
    default_seal_variant_for_revision,
    encode_section_tag,
)
from .models import (
    AndroidLayout,
    Block00SimpleVars,
    Block01Scripts,
    Block02Pools,
    SavedSaveFile,
)
from .parser import SaveFormatError


def _default_android_prefs_bytes() -> bytes:
    """Pack the 31-byte Android preferences block (+385..+415) with clean stock defaults."""
    p = DEFAULT_ANDROID_PREFS
    buf = bytearray(31)
    buf[0] = p["blur_on"]             # +385
    buf[1] = p["music_volume"]        # +386
    buf[2] = p["sfx_volume"]          # +387
    buf[3] = p["use_vibration"]       # +388
    buf[4] = p["radio_station"]       # +389
    buf[5] = p["show_subtitles"]      # +390
    buf[6] = p["language"]            # +391
    buf[7] = p["use_widescreen"]      # +392 (+393..395 pad)
    struct.pack_into("<ii", buf, 11, p["screen_x_offset"], p["screen_y_offset"])  # +396, +400
    buf[19] = p["display_hud"]        # +404 (+405..407 pad)
    struct.pack_into("<i", buf, 23, p["radar_mode"])  # +408
    buf[27] = p["use_bass"]           # +412
    buf[28] = p["auto_retune"]        # +413
    buf[29] = p["audio_output_mode"]  # +414 (+415 pad)
    return bytes(buf)


def _serialize_block00(b0: Block00SimpleVars, platform: str) -> bytes:
    out = bytearray(BLOCK_TAG)
    if platform == "pc":
        body = bytearray(PC_BLOCK0_BODY_SIZE)
        struct.pack_into("<I", body, 0, b0.version_id)
        name_bytes = b0.raw_save_name[:100]
        body[4 : 4 + len(name_bytes)] = name_bytes
        assert len(b0.common_middle) == 180
        body[0x68:0x11C] = b0.common_middle
        body[0x11C] = b0.ciney_cam_help & 0xFF
        st = b0.system_time
        struct.pack_into(
            "<8H", body, 0x11E,
            st.year, st.month, st.day_of_week, st.day,
            st.hour, st.minute, st.second, st.milliseconds,
        )
        struct.pack_into("<I", body, 0x130, b0.waypoint_blip)
        body[0x134] = b0.quit_enter_car_help & 0xFF
        body[0x135] = b0.taxi_nitro_cheat & 0xFF
        body[0x136] = b0.pimp_cheat & 0xFF
        out.extend(body)
    else:
        body = bytearray(ANDROID_BLOCK0_BODY_SIZE)
        struct.pack_into("<I", body, 0, b0.version_id)
        name_bytes = b0.raw_save_name[:200]
        body[4 : 4 + len(name_bytes)] = name_bytes
        assert len(b0.common_middle) == 180
        body[0xCC:0x180] = b0.common_middle
        body[0x180] = b0.ciney_cam_help & 0xFF
        prefs = b0.android_prefs_raw if (b0.android_prefs_raw and len(b0.android_prefs_raw) == 31) else _default_android_prefs_bytes()
        body[0x181:0x1A0] = prefs
        struct.pack_into("<I", body, 0x1A0, b0.waypoint_blip)
        body[0x1A4] = b0.quit_enter_car_help & 0xFF
        body[0x1A5] = b0.taxi_nitro_cheat & 0xFF
        body[0x1A6] = b0.pimp_cheat & 0xFF
        struct.pack_into("<i", body, 0x1A8, b0.cp_index)
        out.extend(body)
    return bytes(out)


def _serialize_block01(b1: Block01Scripts, platform: str) -> bytes:
    out = bytearray(BLOCK_TAG)
    out.extend(struct.pack("<I", len(b1.script_space)))
    out.extend(b1.script_space)
    assert len(b1.fixed_middle) == 2290
    out.extend(b1.fixed_middle)
    out.extend(
        struct.pack(
            "<IIHHII",
            b1.main_script_size,
            b1.largest_mission_size,
            b1.mission_count,
            b1.exclusive_mission_count,
            b1.max_mission_locals,
            len(b1.threads),
        )
    )
    if platform == "android":
        out.extend(struct.pack("<i", b1.save_game_state_type))

    for thr in b1.threads:
        out.extend(struct.pack("<H", thr.handle & 0xFFFF))
        if platform == "android":
            out.extend(struct.pack("<i", thr.streamed_script_index))
            if thr.handle & 0x8000:
                if thr.mission_code is None or thr.mission_locals is None:
                    raise SaveFormatError("Mission thread missing mission_code/mission_locals payload.")
                out.extend(thr.mission_code)
                out.extend(thr.mission_locals)

        out.extend(struct.pack("<II", thr.p_next & 0xFFFFFFFF, thr.p_prev & 0xFFFFFFFF))
        raw_nm = thr.raw_name[:8].ljust(8, b"\x00")
        out.extend(raw_nm)
        out.extend(struct.pack("<II", thr.base_ip & 0xFFFFFFFF, thr.current_ip & 0xFFFFFFFF))
        out.extend(struct.pack("<8I", *(x & 0xFFFFFFFF for x in thr.return_stack[:8])))
        out.extend(struct.pack("<HH", thr.stack_depth & 0xFFFF, thr.stack_depth_pad & 0xFFFF))

        n_locals = 40 if platform == "android" else 32
        locs = (thr.locals + [0] * n_locals)[:n_locals]
        out.extend(struct.pack(f"<{n_locals}i", *locs))
        out.extend(struct.pack("<2I", thr.timers[0] & 0xFFFFFFFF, thr.timers[1] & 0xFFFFFFFF))
        assert len(thr.flags_tail) == 28
        out.extend(thr.flags_tail)
        out.extend(struct.pack("<I", thr.relative_ip & 0xFFFFFFFF))
        out.extend(struct.pack("<8I", *(x & 0xFFFFFFFF for x in thr.relative_return_stack[:8])))

    if platform == "android":
        out.extend(b1.resource_manager_raw)
        out.extend(struct.pack("<i", b1.is_odd_job))
        if b1.mission_text is not None and b1.mission_replay_setting is not None:
            out.extend(b1.mission_text[:8].ljust(8, b"\x00"))
            out.extend(struct.pack("<i", b1.mission_replay_setting))

    return bytes(out)


def _serialize_block02(b2: Block02Pools, platform: str, android_layout: AndroidLayout) -> bytes:
    out = bytearray(BLOCK_TAG)
    out.extend(struct.pack("<I", len(b2.peds)))

    for ped in b2.peds:
        out.extend(struct.pack("<IiI", ped.handle, ped.model_id, ped.ped_type))
        if 290 <= ped.model_id <= 299:
            nm = (ped.special_model_name or b"")[:9].ljust(9, b"\x00")
            out.extend(nm)
        assert len(ped.weapons_raw) == 364

        if platform == "pc":
            body = bytearray(PC_PED_BODY_SIZE)
            struct.pack_into("<5f", body, 0, ped.pos[0], ped.pos[1], ped.pos[2], ped.health, ped.armor)
            body[20:384] = ped.weapons_raw
            body[384] = ped.created_by & 0xFF
            struct.pack_into("<b", body, 385, ped.current_weapon)
            body[386] = ped.area_code & 0xFF
            struct.pack_into("<i", body, 388, ped.last_entry_exit)
            body[392] = ped.melee_combo & 0xFF
            body[393] = ped.melee_flags & 0xFF
            out.extend(struct.pack("<I", PC_PED_BODY_SIZE))
            out.extend(body)
        else:
            body = bytearray(ANDROID_PED_BODY_SIZE)
            struct.pack_into("<6f", body, 0, ped.pos[0], ped.pos[1], ped.pos[2], ped.heading, ped.health, ped.armor)
            body[24:388] = ped.weapons_raw
            body[388] = ped.created_by & 0xFF
            struct.pack_into("<b", body, 389, ped.current_weapon)
            body[390] = ped.area_code & 0xFF
            struct.pack_into("<i", body, 392, ped.last_entry_exit)
            body[396] = ped.melee_combo & 0xFF
            body[397] = ped.melee_flags & 0xFF
            pflags = (ped.ped_and_phys_flags or b"")[:20].ljust(20, b"\x00")
            body[400:420] = pflags
            out.extend(struct.pack("<I", ANDROID_PED_BODY_SIZE))
            out.extend(body)

        if ped.ped_type == 0:
            if ped.player_ext_base is None or len(ped.player_ext_base) != 132:
                raise SaveFormatError("Player1 ped missing 132-byte player_ext_base.")
            if platform == "pc":
                out.extend(struct.pack("<I", PC_PLAYER_EXT_BODY_SIZE))
                out.extend(ped.player_ext_base)
            else:
                out.extend(struct.pack("<I", ANDROID_PLAYER_EXT_BODY_SIZE))
                out.extend(ped.player_ext_base)
                out.extend(struct.pack("<f", ped.wanted_multiplier))

    if platform == "android":
        out.extend(struct.pack("<I", b2.vehicle_count))
        out.extend(b2.vehicles_raw)
        out.extend(struct.pack("<4i", *b2.vehicle_tail_handles))
        if b2.is_mission_save:
            out.extend(b2.mission_pool_data_raw)
            return bytes(out)

    out.extend(struct.pack("<I", len(b2.objects)))
    for obj in b2.objects:
        assert len(obj.head_32) == 32
        if platform == "pc":
            body = bytearray(PC_OBJECT_BODY_SIZE)
            body[:0x20] = obj.head_32
            struct.pack_into("<I", body, 0x20, obj.entity_flags_lo & 0xFFFFFFFF)
            struct.pack_into("<I", body, 0x28, obj.object_flags & 0xFFFFFFFF)
            body[0x2C] = obj.created_by & 0xFF
            body[0x2D] = obj.col_damage_effect & 0xFF
            body[0x2E] = obj.stored_col_damage_effect & 0xFF
            body[0x2F] = obj.physical_flags & 0xFF
            out.extend(struct.pack("<IiI", obj.handle, obj.model_id, PC_OBJECT_BODY_SIZE))
            out.extend(body)
        else:
            body = bytearray(ANDROID_OBJECT_BODY_SIZE)
            body[:0x20] = obj.head_32
            if android_layout == "2.10":
                struct.pack_into("<II", body, 0x20, obj.entity_flags_lo & 0xFFFFFFFF, obj.entity_flags_hi & 0xFFFFFFFF)
                struct.pack_into("<I", body, 0x2A, obj.object_flags & 0xFFFFFFFF)
                body[0x2E] = obj.created_by & 0xFF
                body[0x2F] = obj.col_damage_effect & 0xFF
                body[0x30] = obj.stored_col_damage_effect & 0xFF
                body[0x31] = obj.physical_flags & 0xFF
                struct.pack_into("<h", body, 0x32, obj.streamed_script_brain)
            else:
                struct.pack_into("<I", body, 0x20, obj.entity_flags_lo & 0xFFFFFFFF)
                struct.pack_into("<I", body, 0x28, obj.object_flags & 0xFFFFFFFF)
                body[0x2C] = obj.created_by & 0xFF
                body[0x2D] = obj.col_damage_effect & 0xFF
                body[0x2E] = obj.stored_col_damage_effect & 0xFF
                body[0x2F] = obj.physical_flags & 0xFF
                struct.pack_into("<h", body, 0x30, obj.streamed_script_brain)
            out.extend(struct.pack("<IiI", obj.handle, obj.model_id, ANDROID_OBJECT_BODY_SIZE))
            out.extend(body)

    return bytes(out)


_DEFAULT_DE_PREFS_15 = bytes.fromhex("010000006464010201000001010101")
_DEFAULT_DE_PED_TAIL_56 = bytes.fromhex("38000000ffffffff" + "00" * 24 + "1200fc10" + "00" * 20)
_DEFAULT_DE_OBJ_TAIL_36 = bytes.fromhex("ffffffffffffffff" + "00" * 24 + "00007a44")
_DEFAULT_DE_POOLS_GAP_22 = bytes.fromhex("000000000000000000e5000000000200000000000000")


def _encode_de_key(b0: Block00SimpleVars) -> bytes:
    if b0.raw_save_name and b0.raw_save_name.endswith(b"\x00") and len(b0.raw_save_name) <= 64:
        return b0.raw_save_name
    clean = (b0.save_name or "ITBEG").strip().encode("ascii", errors="ignore")[:62]
    return (clean or b"ITBEG") + b"\x00"


def _serialize_de_simple_vars(b0: Block00SimpleVars, raw_key: bytes) -> bytes:
    cm = b0.common_middle
    assert len(cm) == 180
    body = bytearray(DE_SIMPLE_VARS_BODY_SIZE)
    struct.pack_into("<I", body, 0x00, b0.version_id & 0xFFFFFFFF)
    body[0x04] = cm[0]
    body[0x05:0x09] = cm[4:8]
    body[0x09:0x15] = cm[8:20]
    body[0x15:0x1D] = cm[20:28]
    body[0x1D:0x27] = cm[28:38]
    struct.pack_into("<I", body, 0x27, 1 if cm[40] else 0)
    body[0x2B:0x3F] = cm[44:64]
    body[0x3F:0x45] = cm[64:70]
    body[0x45:0x59] = cm[72:92]
    body[0x59] = b0.de_extra_cam_byte & 0xFF
    body[0x5A:0x5E] = cm[92:96]
    struct.pack_into("<I", body, 0x5E, 1 if cm[96] else 0)
    body[0x62:0x66] = cm[100:104]
    struct.pack_into("<I", body, 0x66, 1 if cm[104] else 0)
    body[0x6A:0x6E] = cm[108:112]
    body[0x6E:0x72] = cm[112:116]
    body[0x72:0x76] = cm[116:120]
    struct.pack_into("<I", body, 0x76, 1 if cm[120] else 0)
    struct.pack_into("<I", body, 0x7A, 1 if cm[121] else 0)
    body[0x7E:0x82] = cm[124:128]
    body[0x82:0x86] = cm[128:132]
    if b0.de_mid_zero_block is not None and len(b0.de_mid_zero_block) == 23:
        body[0x86:0x9D] = b0.de_mid_zero_block
    body[0x9D] = b0.ciney_cam_help & 0xFF
    prefs = b0.de_prefs_raw if (b0.de_prefs_raw is not None and len(b0.de_prefs_raw) == 15) else _DEFAULT_DE_PREFS_15
    body[0x9E:0xAD] = prefs
    struct.pack_into("<I", body, 0xAD, b0.waypoint_blip & 0xFFFFFFFF)
    struct.pack_into("<I", body, 0xB1, 1 if b0.quit_enter_car_help else 0)
    body[0xB5] = b0.taxi_nitro_cheat & 0xFF
    body[0xB6] = b0.pimp_cheat & 0xFF
    struct.pack_into("<i", body, 0xB7, b0.cp_index)
    return struct.pack("<I", len(raw_key)) + raw_key + bytes(body)


def _serialize_de_scripts(b1: Block01Scripts) -> bytes:
    # Identical payload to Android Block 1 without the 5-byte "BLOCK" prefix
    return _serialize_block01(b1, "android")[len(BLOCK_TAG) :]


def _serialize_de_pools(b2: Block02Pools, revision: int) -> bytes:
    has_extra_entity_byte = revision >= DE_REVISION_41
    out = bytearray()
    out.extend(struct.pack("<I", len(b2.peds)))

    for ped in b2.peds:
        out.extend(struct.pack("<IiI", ped.handle, ped.model_id, ped.ped_type))
        if 290 <= ped.model_id <= 299:
            nm = (ped.special_model_name or b"")[:9].ljust(9, b"\x00")
            out.extend(nm)
        assert len(ped.weapons_raw) == 364

        body = bytearray(DE_PED_BODY_SIZE)
        struct.pack_into("<6f", body, 0, ped.pos[0], ped.pos[1], ped.pos[2], ped.heading, ped.health, ped.armor)
        body[24:388] = ped.weapons_raw
        body[388] = ped.created_by & 0xFF
        struct.pack_into("<b", body, 389, ped.current_weapon)
        body[390] = ped.area_code & 0xFF
        struct.pack_into("<i", body, 392, ped.last_entry_exit)
        body[396] = ped.melee_combo & 0xFF
        body[397] = ped.melee_flags & 0xFF
        pflags = (ped.ped_and_phys_flags or b"")[:20].ljust(20, b"\x00")
        body[400:420] = pflags
        tail56 = (
            ped.de_tail_56
            if (ped.de_tail_56 is not None and len(ped.de_tail_56) == DE_PED_TAIL_SIZE)
            else _DEFAULT_DE_PED_TAIL_56
        )
        body[420:476] = tail56
        out.extend(struct.pack("<I", DE_PED_BODY_SIZE))
        out.extend(body)
        if has_extra_entity_byte:
            out.append(ped.de_extra_byte & 0xFF)

        if ped.ped_type == 0:
            if ped.player_ext_base is None or len(ped.player_ext_base) != 132:
                raise SaveFormatError("Player1 ped missing 132-byte player_ext_base.")
            out.extend(struct.pack("<I", ANDROID_PLAYER_EXT_BODY_SIZE))
            out.extend(ped.player_ext_base)
            out.extend(struct.pack("<f", ped.wanted_multiplier))

    out.extend(struct.pack("<I", b2.vehicle_count))
    out.extend(b2.vehicles_raw)
    out.extend(struct.pack("<4i", *b2.vehicle_tail_handles))

    gap22 = (
        b2.de_pools_gap22
        if (b2.de_pools_gap22 is not None and len(b2.de_pools_gap22) == DE_POOLS_GAP_SIZE)
        else _DEFAULT_DE_POOLS_GAP_22
    )
    out.extend(gap22)

    if b2.de_is_autosave_pool:
        out.extend(b2.de_autosave_post_gap_raw)
        return bytes(out)

    out.extend(struct.pack("<I", len(b2.objects)))
    for obj in b2.objects:
        assert len(obj.head_32) == 32
        body = bytearray(DE_OBJECT_BODY_SIZE)
        body[:0x20] = obj.head_32
        struct.pack_into("<II", body, 0x20, obj.entity_flags_lo & 0xFFFFFFFF, obj.entity_flags_hi & 0xFFFFFFFF)
        if len(obj.de_pad_28_29) == 2:
            body[0x28:0x2A] = obj.de_pad_28_29
        struct.pack_into("<I", body, 0x2A, obj.object_flags & 0xFFFFFFFF)
        body[0x2E] = obj.created_by & 0xFF
        body[0x2F] = obj.col_damage_effect & 0xFF
        body[0x30] = obj.stored_col_damage_effect & 0xFF
        body[0x31] = obj.physical_flags & 0xFF
        struct.pack_into("<h", body, 0x32, obj.streamed_script_brain)
        tail36 = (
            obj.de_tail_36
            if (obj.de_tail_36 is not None and len(obj.de_tail_36) == DE_OBJECT_TAIL_SIZE)
            else _DEFAULT_DE_OBJ_TAIL_36
        )
        body[52:88] = tail36
        out.extend(struct.pack("<IiI", obj.handle, obj.model_id, DE_OBJECT_BODY_SIZE))
        out.extend(body)
        if has_extra_entity_byte:
            out.append(obj.de_extra_byte & 0xFF)

    return bytes(out)


def _serialize_de_save_bytes(save: SavedSaveFile) -> bytes:
    """Serialize a SavedSaveFile into exact GTA:SA Definitive Edition format with MD5 seal."""
    revision = save.de_revision if save.de_revision is not None else DE_REVISION_41
    seal_variant = save.de_seal_variant or default_seal_variant_for_revision(revision)
    if not save.de_metadata_raw:
        raise SaveFormatError("Definitive Edition save missing METADATA payload.")
    if save.post_effects_raw is None or len(save.post_effects_raw) != ANDROID_POSTEFFECTS_BODY_SIZE:
        raise SaveFormatError("Definitive Edition save missing 348-byte CPostEffects payload.")

    raw_key = _encode_de_key(save.block00)

    buf = bytearray()
    # Header: magic + rev + 16B seal placeholder + rev + FDateTime + u32 key_len + key + rev + rev
    buf.extend(DE_MAGIC)
    buf.extend(struct.pack("<I", revision))
    buf.extend(b"\x00" * 16)
    buf.extend(struct.pack("<I", revision))
    buf.extend(struct.pack("<q", save.block00.de_timestamp_ticks))
    buf.extend(struct.pack("<I", len(raw_key)))
    buf.extend(raw_key)
    buf.extend(struct.pack("<II", revision, revision))

    def _write_sec(name: str, payload: bytes) -> None:
        buf.extend(encode_section_tag(name))
        buf.extend(payload)

    _write_sec("SIMPLE_VARIABLES", _serialize_de_simple_vars(save.block00, raw_key))
    _write_sec("METADATA", save.de_metadata_raw)
    _write_sec("SCRIPTS", _serialize_de_scripts(save.block01))
    _write_sec("POOLS", _serialize_de_pools(save.block02, revision))
    _write_sec("GARAGES", save.raw_blocks[3])
    _write_sec("GAMELOGIC", save.raw_blocks[4])
    _write_sec("PATHS", save.raw_blocks[5])
    _write_sec("PICKUPS", save.raw_blocks[6])
    _write_sec("RESTART", save.raw_blocks[8])

    # RADAR: 250 * 40B + 2B tail
    radar_buf = bytearray()
    for i in range(ANDROID_RADAR_BLIPS_V4):
        if i < len(save.radar_blips):
            assert len(save.radar_blips[i]) == RADAR_BLIP_SIZE
            radar_buf.extend(save.radar_blips[i])
        else:
            radar_buf.extend(b"\x00" * RADAR_BLIP_SIZE)
    tail2 = save.de_radar_tail2[:2].ljust(2, b"\x00") if save.de_radar_tail2 else b"\x01\x00"
    radar_buf.extend(tail2)
    _write_sec("RADAR", bytes(radar_buf))

    _write_sec("ZONES", save.raw_blocks[10])
    _write_sec("GANGS", save.raw_blocks[11])
    _write_sec("CARGENERATORS", save.raw_blocks[12])
    _write_sec("PLAYERINFO", save.raw_blocks[15])

    # STATS: canonical 1,940 B -> 1,948 B (+4B int stat 343 at 0x4C4, +4B tail at 0x798)
    st_canon = save.raw_blocks[16]
    if len(st_canon) != CLASSIC_STATS_BODY_SIZE:
        raise SaveFormatError(f"Expected canonical 1,940-byte STATS block, got {len(st_canon)}.")
    st_tail4 = save.de_stats_tail4[:4].ljust(4, b"\x00")
    stats_de = st_canon[:0x4C4] + struct.pack("<i", save.de_stats_extra_stat) + st_canon[0x4C4:] + st_tail4
    _write_sec("STATS", stats_de)

    _write_sec("SETPIECES", save.raw_blocks[17])
    _write_sec("STREAMING", save.raw_blocks[18])
    _write_sec("PEDTYPE", save.raw_blocks[19])
    _write_sec("TAGS", save.raw_blocks[20])
    _write_sec("IPLS", save.raw_blocks[21])
    _write_sec("SHOPPING", save.raw_blocks[22])

    # GANGWARS: u32(124) + 88B base + 8B mobile ext + 28B DE tail
    assert len(save.gang_wars_base) == PC_GANGWARS_BODY_SIZE
    gw_ext = save.gang_wars_mobile_ext[:8].ljust(8, b"\x00")
    gw_tail = save.de_gangwars_tail28[:DE_GANGWARS_TAIL_SIZE].ljust(DE_GANGWARS_TAIL_SIZE, b"\x00")
    _write_sec("GANGWARS", struct.pack("<I", DE_GANGWARS_BODY_SIZE) + save.gang_wars_base + gw_ext + gw_tail)

    _write_sec("STUNTJUMPS", save.raw_blocks[24])
    _write_sec("ENTRYEXIT", save.raw_blocks[25])
    _write_sec("RADIO", save.raw_blocks[26])
    _write_sec("USER_3DMARKERS", save.raw_blocks[27])
    _write_sec("POSTEFFECTS", struct.pack("<I", ANDROID_POSTEFFECTS_BODY_SIZE) + save.post_effects_raw)

    # BRIEFS: 20 entries
    br_buf = bytearray()
    if save.de_briefs is not None and len(save.de_briefs) == 20:
        de_briefs = save.de_briefs
    elif save.briefs is not None and len(save.briefs) == 20:
        de_briefs = [(lbl, b"", nums) for lbl, nums in save.briefs]
    else:
        de_briefs = [(b"", b"", (-1, -1, -1, -1, -1, -1))] * 20
    for s1, s2, nums in de_briefs:
        if s1:
            br_buf.extend(struct.pack("<i", len(s1)))
            br_buf.extend(s1)
            br_buf.extend(struct.pack("<i", len(s2)))
            br_buf.extend(s2)
            br_buf.extend(struct.pack("<6i", *nums[:6]))
        else:
            br_buf.extend(struct.pack("<i", 0))
    _write_sec("BRIEFS", bytes(br_buf))

    if save.de_has_searchlights:
        _write_sec("SEARCHLIGHTS", save.de_searchlights_raw or b"\x00")

    apply_de_seal(buf, seal_variant)
    return bytes(buf)


def serialize_save_bytes(save: SavedSaveFile) -> bytes:
    """Serialize a SavedSaveFile into exact binary format with padding and checksum/seal."""
    platform = save.platform
    if platform == "de":
        return _serialize_de_save_bytes(save)
    android_layout: AndroidLayout = save.android_layout or "2.10"

    buf = bytearray()
    buf.extend(_serialize_block00(save.block00, platform))
    buf.extend(_serialize_block01(save.block01, platform))
    buf.extend(_serialize_block02(save.block02, platform, android_layout))

    for blk_idx in range(3, 28):
        buf.extend(BLOCK_TAG)
        if blk_idx == 9:
            target_blips = PC_RADAR_BLIPS if platform == "pc" else ANDROID_RADAR_BLIPS_V4
            for i in range(target_blips):
                if i < len(save.radar_blips):
                    assert len(save.radar_blips[i]) == RADAR_BLIP_SIZE
                    buf.extend(save.radar_blips[i])
                else:
                    buf.extend(b"\x00" * RADAR_BLIP_SIZE)
        elif blk_idx == 23:
            assert len(save.gang_wars_base) == PC_GANGWARS_BODY_SIZE
            if platform == "pc":
                buf.extend(struct.pack("<I", PC_GANGWARS_BODY_SIZE))
                buf.extend(save.gang_wars_base)
            else:
                ext = save.gang_wars_mobile_ext[:8].ljust(8, b"\x00")
                buf.extend(struct.pack("<I", ANDROID_GANGWARS_BODY_SIZE))
                buf.extend(save.gang_wars_base)
                buf.extend(ext)
        else:
            buf.extend(save.raw_blocks[blk_idx])

    if platform == "android":
        if save.post_effects_raw is None or len(save.post_effects_raw) != ANDROID_POSTEFFECTS_BODY_SIZE:
            raise SaveFormatError("Android save missing 348-byte CPostEffects payload.")
        buf.extend(BLOCK_TAG)
        buf.extend(struct.pack("<I", ANDROID_POSTEFFECTS_BODY_SIZE))
        buf.extend(save.post_effects_raw)

        # SaveBriefs: exactly 20 entries (no BLOCK tag)
        briefs = save.briefs if (save.briefs is not None and len(save.briefs) == 20) else [(b"", (-1,) * 6)] * 20
        for label, nums in briefs:
            if label:
                buf.extend(struct.pack("<i", len(label)))
                buf.extend(label)
                buf.extend(struct.pack("<6i", *nums[:6]))
            else:
                buf.extend(struct.pack("<i", 0))

    # Pad to target file size - 4 and append 32-bit unsigned byte-sum checksum
    if platform == "pc":
        if len(buf) > PC_FILE_SIZE - 4:
            raise SaveFormatError(f"PC save payload ({len(buf)} bytes) exceeds max {PC_FILE_SIZE - 4} bytes.")
        target_size = PC_FILE_SIZE
    else:
        min_needed = len(buf) + 4
        if min_needed <= ANDROID_DEFAULT_FILE_SIZE:
            target_size = ANDROID_DEFAULT_FILE_SIZE
        else:
            # Round up to next multiple of 65,000-byte work buffer
            chunks = (min_needed + ANDROID_WORK_BUFFER - 1) // ANDROID_WORK_BUFFER
            target_size = chunks * ANDROID_WORK_BUFFER

    buf.extend(b"\x00" * (target_size - 4 - len(buf)))
    checksum = sum(buf) & 0xFFFFFFFF
    buf.extend(struct.pack("<I", checksum))
    return bytes(buf)


def write_save_file(save: SavedSaveFile, path: str | Path) -> int:
    """Serialize and write a SavedSaveFile to disk. Returns bytes written."""
    raw = serialize_save_bytes(save)
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(raw)
    return len(raw)
