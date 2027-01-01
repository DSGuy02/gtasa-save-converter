"""Strict sequential binary parser for GTA: San Andreas save files (Classic PC, Android & Definitive Edition)."""
from __future__ import annotations

import struct
from pathlib import Path

from .constants import (
    ANDROID_BLOCK0_BODY_SIZE,
    ANDROID_GANGWARS_BODY_SIZE,
    ANDROID_OBJECT_BODY_SIZE,
    ANDROID_PED_BODY_SIZE,
    ANDROID_PLAYER_EXT_BODY_SIZE,
    ANDROID_POSTEFFECTS_BODY_SIZE,
    ANDROID_RADAR_BLIPS_V4,
    ANDROID_VERSION_IDS,
    BLOCK1_FIXED_MIDDLE_SIZE,
    BLOCK_TAG,
    DE_GANGWARS_BODY_SIZE,
    DE_MAGIC,
    DE_OBJECT_BODY_SIZE,
    DE_OTHER_GAME_REVISIONS,
    DE_PED_BODY_SIZE,
    DE_POOLS_GAP_SIZE,
    DE_RADAR_BODY_SIZE,
    DE_REVISION_41,
    DE_SEAL_LENGTH,
    DE_SEAL_OFFSET,
    DE_SIMPLE_VARS_BODY_SIZE,
    DE_STATS_BODY_SIZE,
    PC_BLOCK0_BODY_SIZE,
    PC_GANGWARS_BODY_SIZE,
    PC_OBJECT_BODY_SIZE,
    PC_PED_BODY_SIZE,
    PC_PLAYER_EXT_BODY_SIZE,
    PC_RADAR_BLIPS,
    PC_V1_MAIN_SIZE,
    PC_V2_MAIN_SIZE,
    RADAR_BLIP_SIZE,
    VEHICLE_IDS_BIKE_BMX_BOAT,
    VEHICLE_IDS_TRAIN,
)
from .de_container import (
    DeContainerError,
    decompress_ue_metadata,
    default_seal_variant_for_revision,
    detect_de_seal,
    locate_de_sections,
)
from .models import (
    AndroidLayout,
    Block00SimpleVars,
    Block01Scripts,
    Block02Pools,
    PcVersion,
    Platform,
    SavedObject,
    SavedPed,
    SavedSaveFile,
    ScriptThread,
    SystemTime,
)


class SaveFormatError(ValueError):
    """Raised when a save file is structurally invalid or truncated."""


class _Cursor:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def read(self, n: int) -> bytes:
        end = self.pos + n
        if end > len(self.data):
            raise SaveFormatError(f"Unexpected EOF reading {n} bytes at 0x{self.pos:x} (file len {len(self.data)})")
        out = self.data[self.pos : end]
        self.pos = end
        return out

    def unpack(self, fmt: str):
        sz = struct.calcsize(fmt)
        return struct.unpack(fmt, self.read(sz))

    def expect_block(self, block_idx: int) -> None:
        tag = self.read(5)
        if tag != BLOCK_TAG:
            raise SaveFormatError(
                f"Expected 'BLOCK' signature for Block {block_idx} at 0x{self.pos - 5:x}, got {tag!r}"
            )


def compute_checksum(data: bytes) -> int:
    """Compute GTA:SA unsigned 32-bit byte-sum checksum over all bytes excluding the last 4."""
    return sum(data[:-4]) & 0xFFFFFFFF


def detect_platform(data: bytes) -> tuple[Platform, int | None]:
    """Detect whether raw save bytes are Classic PC, Classic Android, or Definitive Edition.

    For Classic Android, the second tuple element is the Android format version (2/3/4).
    For Definitive Edition, the second tuple element is the DE format revision (e.g. 41 or 33).
    """
    if len(data) >= 48 and data[:4] == DE_MAGIC:
        rev = struct.unpack_from("<I", data, 4)[0]
        if rev in DE_OTHER_GAME_REVISIONS:
            raise SaveFormatError(
                f"Detected {DE_OTHER_GAME_REVISIONS[rev]} save (revision {rev}); "
                "only GTA: San Andreas saves are supported."
            )
        return "de", rev

    if len(data) < 500 or data[:5] != BLOCK_TAG:
        raise SaveFormatError(
            "File does not begin with GTA:SA 'BLOCK' signature or Definitive Edition 00 FF 00 FF magic."
        )

    ver_id = struct.unpack_from("<I", data, 5)[0]
    if data[317:322] == BLOCK_TAG:
        return "pc", None
    if data[433:438] == BLOCK_TAG:
        android_ver = ANDROID_VERSION_IDS.get(ver_id, 4)
        return "android", android_ver
    if data[333:338] == BLOCK_TAG:
        raise SaveFormatError(
            "PS2 save file detected (Block 1 at 0x14D); only Classic PC, Classic Android, and Definitive Edition saves are supported."
        )
    raise SaveFormatError(
        f"Unrecognized save layout (size={len(data)}, version_id=0x{ver_id:08x}, no BLOCK marker at 0x13D or 0x1B1)."
    )


def _detect_android_object_layout(raw_objects: list[tuple[int, int, bytes]]) -> AndroidLayout:
    """Distinguish Android v2.00/v2.10/v2.11 (#pragma pack(2) + 8B CFlags) vs legacy v1.06-v1.08 (4B CFlags)."""
    v210_votes = 0
    v108_votes = 0
    for _, _, body in raw_objects:
        if len(body) != ANDROID_OBJECT_BODY_SIZE:
            continue
        # In v2.10+, m_ObjectCreatedBy (1..4) is at +0x2E and StreamedScriptBrainToLoad (-1 or small idx) is at +0x32..0x33.
        # In v1.08, m_ObjectCreatedBy (1..4) is at +0x2C, StreamedScriptBrainToLoad (-1) is at +0x30..0x31, and +0x32..0x33 is 0x0000 pad.
        brain_210 = struct.unpack_from("<h", body, 0x32)[0]
        brain_108 = struct.unpack_from("<h", body, 0x30)[0]
        tail_108 = struct.unpack_from("<H", body, 0x32)[0]
        if brain_210 == -1 and 1 <= body[0x2E] <= 4:
            v210_votes += 1
        elif brain_108 == -1 and tail_108 == 0 and 1 <= body[0x2C] <= 4:
            v108_votes += 1
    if v108_votes > v210_votes:
        return "1.08"
    return "2.10"


def _parse_block00(cur: _Cursor, platform: Platform) -> Block00SimpleVars:
    cur.expect_block(0)
    if platform == "pc":
        body = cur.read(PC_BLOCK0_BODY_SIZE)
        ver_id = struct.unpack_from("<I", body, 0)[0]
        raw_name = body[4:104]
        save_name = raw_name.split(b"\x00", 1)[0].decode("latin1")
        common_mid = body[0x68:0x11C]  # 180 bytes
        ciney_cam = body[0x11C]
        st_fields = struct.unpack_from("<8H", body, 0x11E)
        sys_time = SystemTime(*st_fields)
        waypoint = struct.unpack_from("<I", body, 0x130)[0]
        quit_help, taxi_nitro, pimp = body[0x134], body[0x135], body[0x136]
        return Block00SimpleVars(
            version_id=ver_id,
            save_name=save_name,
            raw_save_name=raw_name,
            common_middle=common_mid,
            ciney_cam_help=ciney_cam,
            waypoint_blip=waypoint,
            quit_enter_car_help=quit_help,
            taxi_nitro_cheat=taxi_nitro,
            pimp_cheat=pimp,
            system_time=sys_time,
        )
    else:
        body = cur.read(ANDROID_BLOCK0_BODY_SIZE)
        ver_id = struct.unpack_from("<I", body, 0)[0]
        raw_name = body[4:204]
        # First 24 UTF-16LE chars (48 bytes) hold the GXT mission key
        name_chars = []
        for i in range(0, 48, 2):
            ch = struct.unpack_from("<H", raw_name, i)[0]
            if ch == 0:
                break
            name_chars.append(chr(ch))
        save_name = "".join(name_chars)
        common_mid = body[0xCC:0x180]  # 180 bytes (identical layout to PC +0x68..+0x11B!)
        ciney_cam = body[0x180]
        prefs_raw = body[0x181:0x1A0]  # 31 bytes (+385..+415)
        waypoint = struct.unpack_from("<I", body, 0x1A0)[0]
        quit_help, taxi_nitro, pimp = body[0x1A4], body[0x1A5], body[0x1A6]
        cp_index = struct.unpack_from("<i", body, 0x1A8)[0]
        return Block00SimpleVars(
            version_id=ver_id,
            save_name=save_name,
            raw_save_name=raw_name,
            common_middle=common_mid,
            ciney_cam_help=ciney_cam,
            waypoint_blip=waypoint,
            quit_enter_car_help=quit_help,
            taxi_nitro_cheat=taxi_nitro,
            pimp_cheat=pimp,
            android_prefs_raw=prefs_raw,
            cp_index=cp_index,
        )


def _parse_block01(cur: _Cursor, platform: Platform) -> tuple[Block01Scripts, bool]:
    """Parse Block 1 (CTheScripts). Returns (Block01Scripts, is_mission_save)."""
    cur.expect_block(1)
    (var_space_size,) = cur.unpack("<I")
    if var_space_size > 200_000 or var_space_size % 4 != 0:
        raise SaveFormatError(f"Invalid ScriptSpace size: {var_space_size}")
    script_space = cur.read(var_space_size)
    fixed_middle = cur.read(BLOCK1_FIXED_MIDDLE_SIZE)
    main_sz, largest_mis, n_mis, n_excl, max_loc, n_threads = cur.unpack("<IIHHII")

    save_state_type = 0
    if platform == "android":
        (save_state_type,) = cur.unpack("<i")

    threads: list[ScriptThread] = []
    has_mission_area = False
    is_mission_save = False

    for _ in range(n_threads):
        (handle,) = cur.unpack("<H")
        streamed_idx = -1
        mission_code = None
        mission_locals = None
        if platform == "android":
            (streamed_idx,) = cur.unpack("<i")
            if handle & 0x8000:
                has_mission_area = True
                if save_state_type == 0:  # eCheckpointSave
                    is_mission_save = True
                mission_code = cur.read(69_000)
                mission_locals = cur.read(4_096)

        p_next, p_prev = cur.unpack("<II")
        raw_name = cur.read(8)
        name = raw_name.split(b"\x00", 1)[0].decode("latin1")
        base_ip, cur_ip = cur.unpack("<II")
        ret_stack = list(cur.unpack("<8I"))
        stack_depth, _pad = cur.unpack("<HH")
        n_locals = 40 if platform == "android" else 32
        locals_list = list(cur.unpack(f"<{n_locals}i"))
        timers = list(cur.unpack("<2I"))
        flags_tail = cur.read(28)
        (rel_ip,) = cur.unpack("<I")
        rel_ret = list(cur.unpack("<8I"))

        threads.append(
            ScriptThread(
                handle=handle,
                streamed_script_index=streamed_idx,
                p_next=p_next,
                p_prev=p_prev,
                name=name,
                raw_name=raw_name,
                base_ip=base_ip,
                current_ip=cur_ip,
                return_stack=ret_stack,
                stack_depth=stack_depth,
                locals=locals_list,
                timers=timers,
                flags_tail=flags_tail,
                relative_ip=rel_ip,
                relative_return_stack=rel_ret,
                mission_code=mission_code,
                mission_locals=mission_locals,
            )
        )

    res_mgr_raw = b"\x00\x00"
    is_odd_job = 0
    mission_text = None
    mission_replay = None

    if platform == "android":
        res_start = cur.pos
        (res_count,) = cur.unpack("<H")
        for _ in range(res_count):
            _arr_entry, _script_idx, res_id, res_type = cur.unpack("<HHiH")
            if res_type == 2 and 290 <= res_id <= 299:
                (slen,) = cur.unpack("<i")
                cur.read(slen)
        res_mgr_raw = cur.data[res_start : cur.pos]

        (is_odd_job,) = cur.unpack("<i")
        if is_odd_job == 1:
            is_mission_save = True
        if has_mission_area:
            mission_text = cur.read(8)
            (mission_replay,) = cur.unpack("<i")

    b1 = Block01Scripts(
        var_space_size=var_space_size,
        script_space=script_space,
        fixed_middle=fixed_middle,
        main_script_size=main_sz,
        largest_mission_size=largest_mis,
        mission_count=n_mis,
        exclusive_mission_count=n_excl,
        max_mission_locals=max_loc,
        threads=threads,
        save_game_state_type=save_state_type,
        resource_manager_raw=res_mgr_raw,
        is_odd_job=is_odd_job,
        mission_text=mission_text,
        mission_replay_setting=mission_replay,
    )
    return b1, is_mission_save


def _parse_android_vehicle_pool(cur: _Cursor) -> tuple[int, bytes, tuple[int, int, int, int]]:
    """Parse Android CPools::LoadVehiclePool accurately across all vehicle classes."""
    (n_veh,) = cur.unpack("<I")
    veh_start = cur.pos
    for _ in range(n_veh):
        _pool_idx, model_id = cur.unpack("<ii")
        (vsz,) = cur.unpack("<I")
        vbody = cur.read(vsz)
        # Check created_by at +72 (offset of m_VehicleCreatedBy in CVehicleSaveStructure)
        created_by = vbody[72] if len(vbody) > 72 else 0
        # Non-bike/bmx/boat/train vehicles call CAutomobile::Load -> CDamageManager (24 bytes)
        if model_id not in VEHICLE_IDS_BIKE_BMX_BOAT and model_id not in VEHICLE_IDS_TRAIN:
            cur.read(24)
        if model_id in VEHICLE_IDS_TRAIN:
            cur.read(1)  # CTrain::CTrainFlags (1 byte)
            if created_by == 2:  # MISSION_VEHICLE
                cur.read(1)  # CTrain::bDisableRandomTrains
        # Driver handle (4B) + 8 passenger handles (32B)
        cur.read(36)
    vehicles_raw = cur.data[veh_start : cur.pos]
    tail_handles = cur.unpack("<4i")
    return n_veh, vehicles_raw, tail_handles


def _parse_block02(
    cur: _Cursor, platform: Platform, is_mission_save: bool
) -> tuple[Block02Pools, AndroidLayout | None]:
    cur.expect_block(2)
    (n_peds,) = cur.unpack("<I")
    peds: list[SavedPed] = []

    for _ in range(n_peds):
        handle, model_id, ped_type = cur.unpack("<IiI")
        special_name = cur.read(9) if 290 <= model_id <= 299 else None
        (sz1,) = cur.unpack("<I")
        body = cur.read(sz1)

        if platform == "pc":
            if sz1 != PC_PED_BODY_SIZE:
                raise SaveFormatError(f"Unexpected PC CPedSaveStructure size {sz1} (expected {PC_PED_BODY_SIZE})")
            px, py, pz, health, armor = struct.unpack_from("<5f", body, 0)
            heading = 0.0
            weapons_raw = body[20:384]
            created_by, cur_weapon, area_code = body[384], struct.unpack_from("<b", body, 385)[0], body[386]
            (last_enex,) = struct.unpack_from("<i", body, 388)
            melee_combo, melee_flags = body[392], body[393]
            ped_flags = b"\x00" * 20
        else:
            if sz1 != ANDROID_PED_BODY_SIZE:
                raise SaveFormatError(
                    f"Unexpected Android CPedSaveStructure size {sz1} (expected {ANDROID_PED_BODY_SIZE})"
                )
            px, py, pz, heading, health, armor = struct.unpack_from("<6f", body, 0)
            weapons_raw = body[24:388]
            created_by, cur_weapon, area_code = body[388], struct.unpack_from("<b", body, 389)[0], body[390]
            (last_enex,) = struct.unpack_from("<i", body, 392)
            melee_combo, melee_flags = body[396], body[397]
            ped_flags = body[400:420]

        player_ext_base = None
        wanted_mult = 1.0
        if ped_type == 0:
            (sz2,) = cur.unpack("<I")
            ext = cur.read(sz2)
            if platform == "pc":
                if sz2 != PC_PLAYER_EXT_BODY_SIZE:
                    raise SaveFormatError(f"Unexpected PC PlayerExt size {sz2}")
                player_ext_base = ext
            else:
                if sz2 != ANDROID_PLAYER_EXT_BODY_SIZE:
                    raise SaveFormatError(f"Unexpected Android PlayerExt size {sz2}")
                player_ext_base = ext[:132]
                (wanted_mult,) = struct.unpack_from("<f", ext, 132)

        peds.append(
            SavedPed(
                handle=handle,
                model_id=model_id,
                ped_type=ped_type,
                special_model_name=special_name,
                pos=(px, py, pz),
                heading=heading,
                health=health,
                armor=armor,
                weapons_raw=weapons_raw,
                created_by=created_by,
                current_weapon=cur_weapon,
                area_code=area_code,
                last_entry_exit=last_enex,
                melee_combo=melee_combo,
                melee_flags=melee_flags,
                ped_and_phys_flags=ped_flags,
                player_ext_base=player_ext_base,
                wanted_multiplier=wanted_mult,
            )
        )

    n_veh = 0
    vehicles_raw = b""
    veh_tail = (-1, 3, 1, -1)
    mission_pool_raw = b""
    mission_post_obj_raw = b""

    if platform == "android":
        n_veh, vehicles_raw, veh_tail = _parse_android_vehicle_pool(cur)
        if is_mission_save:
            # Mission/checkpoint saves store variable-length ped tasks, decision makers, timers, audio, etc.
            # Locate the next BLOCK tag (Block 3 Garages) so we can still parse & inspect the rest of the save.
            next_block = cur.data.find(BLOCK_TAG, cur.pos)
            if next_block == -1:
                raise SaveFormatError("Could not locate Block 3 after Android mission save pools.")
            mission_pool_raw = cur.read(next_block - cur.pos)
            return (
                Block02Pools(
                    peds=peds,
                    objects=[],
                    vehicle_count=n_veh,
                    vehicles_raw=vehicles_raw,
                    vehicle_tail_handles=veh_tail,
                    is_mission_save=True,
                    mission_pool_data_raw=mission_pool_raw,
                    mission_post_objects_raw=mission_post_obj_raw,
                ),
                "2.10",
            )

    (n_objects,) = cur.unpack("<I")
    raw_objs: list[tuple[int, int, bytes]] = []
    for _ in range(n_objects):
        handle, model_id, osz = cur.unpack("<IiI")
        obody = cur.read(osz)
        raw_objs.append((handle, model_id, obody))

    android_layout: AndroidLayout | None = None
    objects: list[SavedObject] = []

    if platform == "pc":
        for handle, model_id, obody in raw_objs:
            if len(obody) != PC_OBJECT_BODY_SIZE:
                raise SaveFormatError(f"Unexpected PC CObjectSaveStructure size {len(obody)}")
            head_32 = obody[:0x20]
            (ent_lo,) = struct.unpack_from("<I", obody, 0x20)
            (obj_flags,) = struct.unpack_from("<I", obody, 0x28)
            objects.append(
                SavedObject(
                    handle=handle,
                    model_id=model_id,
                    head_32=head_32,
                    entity_flags_lo=ent_lo,
                    entity_flags_hi=0,
                    object_flags=obj_flags,
                    created_by=obody[0x2C],
                    col_damage_effect=obody[0x2D],
                    stored_col_damage_effect=obody[0x2E],
                    physical_flags=obody[0x2F],
                    streamed_script_brain=-1,
                )
            )
    else:
        android_layout = _detect_android_object_layout(raw_objs)
        for handle, model_id, obody in raw_objs:
            if len(obody) != ANDROID_OBJECT_BODY_SIZE:
                raise SaveFormatError(f"Unexpected Android CObjectSaveStructure size {len(obody)}")
            head_32 = obody[:0x20]
            if android_layout == "2.10":
                ent_lo, ent_hi = struct.unpack_from("<II", obody, 0x20)
                (obj_flags,) = struct.unpack_from("<I", obody, 0x2A)
                created_by = obody[0x2E]
                col_dmg = obody[0x2F]
                stored_col_dmg = obody[0x30]
                phys_flags = obody[0x31]
                (brain,) = struct.unpack_from("<h", obody, 0x32)
            else:
                (ent_lo,) = struct.unpack_from("<I", obody, 0x20)
                ent_hi = 0
                (obj_flags,) = struct.unpack_from("<I", obody, 0x28)
                created_by = obody[0x2C]
                col_dmg = obody[0x2D]
                stored_col_dmg = obody[0x2E]
                phys_flags = obody[0x2F]
                (brain,) = struct.unpack_from("<h", obody, 0x30)
            objects.append(
                SavedObject(
                    handle=handle,
                    model_id=model_id,
                    head_32=head_32,
                    entity_flags_lo=ent_lo,
                    entity_flags_hi=ent_hi,
                    object_flags=obj_flags,
                    created_by=created_by,
                    col_damage_effect=col_dmg,
                    stored_col_damage_effect=stored_col_dmg,
                    physical_flags=phys_flags,
                    streamed_script_brain=brain,
                )
            )

    return (
        Block02Pools(
            peds=peds,
            objects=objects,
            vehicle_count=n_veh,
            vehicles_raw=vehicles_raw,
            vehicle_tail_handles=veh_tail,
            is_mission_save=False,
        ),
        android_layout,
    )


def _read_fixed_or_counted_blocks(
    cur: _Cursor, platform: Platform, android_ver: int | None
) -> tuple[dict[int, bytes], list[bytes], bytes, bytes, bytes | None, list[tuple[bytes, tuple[int, ...]]] | None]:
    """Sequentially parse Blocks 3..27 (+ Block 28 & SaveBriefs on Android)."""
    raw_blocks: dict[int, bytes] = {}

    # Block 3: Garages
    cur.expect_block(3)
    s = cur.pos
    (n_garages,) = cur.unpack("<I")
    # 3B flags + 8*4B counters/CarTypesCollected[4]/LastTimeHelpMessage + 80*64B stored cars + n_garages*80B
    cur.read(3 + 32 + 80 * 64 + n_garages * 80)
    raw_blocks[3] = cur.data[s : cur.pos]

    # Block 4: GameLogic
    cur.expect_block(4)
    s = cur.pos
    (n_after_death,) = cur.unpack("<i")
    cur.read(1 + 1 + 1 + 4 + max(0, n_after_death) * 16)
    raw_blocks[4] = cur.data[s : cur.pos]

    # Block 5: Paths
    cur.expect_block(5)
    s = cur.pos
    (n_paths,) = cur.unpack("<I")
    cur.read(n_paths * 28)
    raw_blocks[5] = cur.data[s : cur.pos]

    # Block 6: Pickups (fixed 19,923 bytes)
    cur.expect_block(6)
    raw_blocks[6] = cur.read(620 * 32 + 2 + 1 + 20 * 4)

    # Block 7: PhoneInfo (empty)
    cur.expect_block(7)
    raw_blocks[7] = b""

    # Block 8: RestartLocations
    cur.expect_block(8)
    s = cur.pos
    (n_hosp,) = cur.unpack("<H")
    cur.read(n_hosp * 20)
    (n_pol,) = cur.unpack("<H")
    cur.read(n_pol * 20)
    cur.read(1 + 12 + 1 + 1 + 12 + 4 + 4 + 12 + 4 + 4)  # 55 bytes tail
    raw_blocks[8] = cur.data[s : cur.pos]

    # Block 9: Radar Blips
    cur.expect_block(9)
    n_blips = PC_RADAR_BLIPS if (platform == "pc" or (android_ver is not None and android_ver < 4)) else ANDROID_RADAR_BLIPS_V4
    radar_raw = cur.read(n_blips * RADAR_BLIP_SIZE)
    radar_blips = [radar_raw[i * RADAR_BLIP_SIZE : (i + 1) * RADAR_BLIP_SIZE] for i in range(n_blips)]
    raw_blocks[9] = radar_raw

    # Block 10: Zones
    cur.expect_block(10)
    s = cur.pos
    _town, n_info1, n_pop, n_info2 = cur.unpack("<IHHH")
    cur.read(n_info1 * 32 + n_pop * 17 + n_info2 * 32 + 100 + 4)
    raw_blocks[10] = cur.data[s : cur.pos]

    # Block 11: Gangs (fixed 160 bytes)
    cur.expect_block(11)
    raw_blocks[11] = cur.read(10 * 16)

    # Block 12: CarGenerators
    cur.expect_block(12)
    s = cur.pos
    (n_cg,) = cur.unpack("<I")
    cur.read(2 + n_cg * 34 + 4 + 15 * 16)
    raw_blocks[12] = cur.data[s : cur.pos]

    # Block 13: PedGenerators (empty)
    cur.expect_block(13)
    raw_blocks[13] = b""

    # Block 14: AudioScriptObjects (empty)
    cur.expect_block(14)
    raw_blocks[14] = b""

    # Block 15: PlayerInfo (4B size prefix + 40B body)
    cur.expect_block(15)
    s = cur.pos
    (pi_sz,) = cur.unpack("<I")
    cur.read(pi_sz)
    raw_blocks[15] = cur.data[s : cur.pos]

    # Block 16: Stats (fixed 1,940 bytes)
    cur.expect_block(16)
    raw_blocks[16] = cur.read(82 * 4 + 223 * 4 + 32 * 4 + 8 + 14 * 4 + 100 * 4 + 128)

    # Block 17: SetPieces (fixed 6,724 bytes)
    cur.expect_block(17)
    raw_blocks[17] = cur.read(4 + 210 * 32)

    # Block 18: Streaming (fixed 26,316 bytes)
    cur.expect_block(18)
    raw_blocks[18] = cur.read(26_316)

    # Block 19: PedRelationships (fixed 640 bytes)
    cur.expect_block(19)
    raw_blocks[19] = cur.read(32 * 20)

    # Block 20: Tags
    cur.expect_block(20)
    s = cur.pos
    (n_tags,) = cur.unpack("<I")
    cur.read(n_tags)
    raw_blocks[20] = cur.data[s : cur.pos]

    # Block 21: IPL
    cur.expect_block(21)
    s = cur.pos
    (n_ipls,) = cur.unpack("<I")
    cur.read(max(0, n_ipls - 1))
    raw_blocks[21] = cur.data[s : cur.pos]

    # Block 22: Shopping
    cur.expect_block(22)
    s = cur.pos
    (n_price_mods,) = cur.unpack("<I")
    cur.read(n_price_mods * 8)
    (n_purchased,) = cur.unpack("<I")
    cur.read(n_purchased)
    raw_blocks[22] = cur.data[s : cur.pos]

    # Block 23: GangWars
    cur.expect_block(23)
    s = cur.pos
    (gw_sz,) = cur.unpack("<I")
    gw_body = cur.read(gw_sz)
    raw_blocks[23] = cur.data[s : cur.pos]
    if platform == "pc":
        if gw_sz != PC_GANGWARS_BODY_SIZE:
            raise SaveFormatError(f"Unexpected PC CGangWars size {gw_sz}")
        gw_base = gw_body
        gw_ext = b"\x00\x00\x00\x00\xff\xff\xff\xff"
    else:
        if gw_sz != ANDROID_GANGWARS_BODY_SIZE:
            raise SaveFormatError(f"Unexpected Android CGangWars size {gw_sz}")
        gw_base = gw_body[:PC_GANGWARS_BODY_SIZE]
        gw_ext = gw_body[PC_GANGWARS_BODY_SIZE:]

    # Block 24: StuntJumps
    cur.expect_block(24)
    s = cur.pos
    (n_usj,) = cur.unpack("<I")
    cur.read(n_usj * 68)
    raw_blocks[24] = cur.data[s : cur.pos]

    # Block 25: EntryExits
    cur.expect_block(25)
    s = cur.pos
    (n_stack,) = cur.unpack("<I")
    cur.read(n_stack * 2)
    while True:
        (origin,) = cur.unpack("<h")
        if origin == -1:
            break
        cur.read(4)  # doorFlags (2B) + destination (2B)
    raw_blocks[25] = cur.data[s : cur.pos]

    # Block 26: RadioData (fixed 3,836 bytes)
    cur.expect_block(26)
    raw_blocks[26] = cur.read(14 * 272 + 23 + 5)

    # Block 27: User 3D Markers (fixed 140 bytes)
    cur.expect_block(27)
    raw_blocks[27] = cur.read(5 * 28)

    post_effects_raw = None
    briefs = None

    if platform == "android":
        if android_ver is None or android_ver >= 3:
            cur.expect_block(28)
            (pe_sz,) = cur.unpack("<I")
            if pe_sz != ANDROID_POSTEFFECTS_BODY_SIZE:
                raise SaveFormatError(f"Unexpected Android CPostEffects size {pe_sz}")
            post_effects_raw = cur.read(pe_sz)
        # SaveBriefs: 20 entries right after Block 28 (no BLOCK tag)
        briefs = []
        for _ in range(20):
            (slen,) = cur.unpack("<i")
            if slen > 0:
                if slen > 128:
                    raise SaveFormatError(f"Invalid SaveBriefs string length {slen} at 0x{cur.pos - 4:x}")
                label = cur.read(slen)
                nums = cur.unpack("<6i")
                briefs.append((label, nums))
            else:
                briefs.append((b"", (-1, -1, -1, -1, -1, -1)))

    return raw_blocks, radar_blips, gw_base, gw_ext, post_effects_raw, briefs


def _parse_de_simple_vars(sec: bytes, header_key: bytes, timestamp_ticks: int) -> Block00SimpleVars:
    if len(sec) < 4:
        raise SaveFormatError("DE SIMPLE_VARIABLES section is truncated.")
    (klen,) = struct.unpack_from("<I", sec, 0)
    if klen < 1 or klen > 64 or 4 + klen + DE_SIMPLE_VARS_BODY_SIZE != len(sec):
        raise SaveFormatError(
            f"Unexpected DE SIMPLE_VARIABLES size {len(sec)} (key_len={klen}, expected {4 + klen + DE_SIMPLE_VARS_BODY_SIZE})."
        )
    raw_key = sec[4 : 4 + klen]
    if raw_key != header_key:
        raise SaveFormatError(f"DE SIMPLE_VARIABLES key {raw_key!r} does not match header key {header_key!r}.")
    save_name = raw_key.split(b"\x00", 1)[0].decode("latin1")
    body = sec[4 + klen :]

    (ver_id,) = struct.unpack_from("<I", body, 0x00)
    # Build canonical 180-byte common_middle (matching Classic PC +0x68..+0x11B / Android +0xCC..+0x17F)
    cm = bytearray(180)
    cm[0] = body[0x04]                           # m_MissionPackGame
    cm[4:8] = body[0x05:0x09]                    # m_CurrLevel
    cm[8:20] = body[0x09:0x15]                   # m_CameraPosition
    cm[20:28] = body[0x15:0x1D]                  # m_MillisecondsPerGameMinute, m_LastClockTick
    cm[28:38] = body[0x1D:0x27]                  # clock[5] + stored_clock[5]
    cm[40] = 1 if struct.unpack_from("<I", body, 0x27)[0] else 0  # m_bHasPlayerCheated (4B UE bool)
    cm[44:64] = body[0x2B:0x3F]                  # timers + frame counter
    cm[64:70] = body[0x3F:0x45]                  # 3x i16 weather
    cm[72:92] = body[0x45:0x59]                  # interp, weather_in_list, rain, car_zoom, ped_zoom
    extra_cam_byte = body[0x59]                  # DE extra byte (0x02)
    cm[92:96] = body[0x5A:0x5E]                  # m_CurrArea (interior)
    cm[96] = 1 if struct.unpack_from("<I", body, 0x5E)[0] else 0  # m_InvertLook4Pad (4B UE bool)
    cm[100:104] = body[0x62:0x66]                # m_ExtraColour
    cm[104] = 1 if struct.unpack_from("<I", body, 0x66)[0] else 0  # m_ExtraColourOn (4B UE bool)
    cm[108:112] = body[0x6A:0x6E]                # m_ExtraColourInter
    cm[112:116] = body[0x6E:0x72]                # m_ExtraColourWeatherType
    cm[116:120] = body[0x72:0x76]                # m_WaterConfiguration
    cm[120] = 1 if struct.unpack_from("<I", body, 0x76)[0] else 0  # m_bLARiots (4B UE bool)
    cm[121] = 1 if struct.unpack_from("<I", body, 0x7A)[0] else 0  # m_bLARiots_NoPoliceCars (4B UE bool)
    cm[124:128] = body[0x7E:0x82]                # m_MaximumWantedLevel
    cm[128:132] = body[0x82:0x86]                # m_nMaximumWantedLevel
    cm[134] = 1                                  # m_nastyGame default when converting to Classic
    mid_zero = body[0x86:0x9D]                   # 23 bytes

    ciney_cam = body[0x9D]
    de_prefs = body[0x9E:0xAD]                   # 15 bytes
    (waypoint,) = struct.unpack_from("<I", body, 0xAD)
    quit_help = 1 if struct.unpack_from("<I", body, 0xB1)[0] else 0
    taxi_nitro = body[0xB5]
    pimp = body[0xB6]
    (cp_index,) = struct.unpack_from("<i", body, 0xB7)

    return Block00SimpleVars(
        version_id=ver_id,
        save_name=save_name,
        raw_save_name=raw_key,
        common_middle=bytes(cm),
        ciney_cam_help=ciney_cam,
        waypoint_blip=waypoint,
        quit_enter_car_help=quit_help,
        taxi_nitro_cheat=taxi_nitro,
        pimp_cheat=pimp,
        cp_index=cp_index,
        de_prefs_raw=de_prefs,
        de_extra_cam_byte=extra_cam_byte,
        de_mid_zero_block=mid_zero,
        de_timestamp_ticks=timestamp_ticks,
    )


def _parse_de_scripts(sec: bytes) -> tuple[Block01Scripts, bool]:
    cur = _Cursor(sec)
    (var_space_size,) = cur.unpack("<I")
    if var_space_size > 200_000 or var_space_size % 4 != 0:
        raise SaveFormatError(f"Invalid DE ScriptSpace size: {var_space_size}")
    script_space = cur.read(var_space_size)
    fixed_middle = cur.read(BLOCK1_FIXED_MIDDLE_SIZE)
    main_sz, largest_mis, n_mis, n_excl, max_loc, n_threads, save_state_type = cur.unpack("<IIHHIIi")

    threads: list[ScriptThread] = []
    has_mission_area = False
    is_mission_save = False

    for _ in range(n_threads):
        handle, streamed_idx = cur.unpack("<Hi")
        mission_code = None
        mission_locals = None
        if handle & 0x8000:
            has_mission_area = True
            if save_state_type == 0:
                is_mission_save = True
            mission_code = cur.read(69_000)
            mission_locals = cur.read(4_096)

        p_next, p_prev = cur.unpack("<II")
        raw_name = cur.read(8)
        name = raw_name.split(b"\x00", 1)[0].decode("latin1")
        base_ip, cur_ip = cur.unpack("<II")
        ret_stack = list(cur.unpack("<8I"))
        stack_depth, stack_pad = cur.unpack("<HH")
        locals_list = list(cur.unpack("<40i"))
        timers = list(cur.unpack("<2I"))
        flags_tail = cur.read(28)
        (rel_ip,) = cur.unpack("<I")
        rel_ret = list(cur.unpack("<8I"))

        threads.append(
            ScriptThread(
                handle=handle,
                streamed_script_index=streamed_idx,
                p_next=p_next,
                p_prev=p_prev,
                name=name,
                raw_name=raw_name,
                base_ip=base_ip,
                current_ip=cur_ip,
                return_stack=ret_stack,
                stack_depth=stack_depth,
                locals=locals_list,
                timers=timers,
                flags_tail=flags_tail,
                relative_ip=rel_ip,
                relative_return_stack=rel_ret,
                mission_code=mission_code,
                mission_locals=mission_locals,
                stack_depth_pad=stack_pad,
            )
        )

    res_start = cur.pos
    (res_count,) = cur.unpack("<H")
    for _ in range(res_count):
        _arr_entry, _script_idx, res_id, res_type = cur.unpack("<HHiH")
        if res_type == 2 and 290 <= res_id <= 299:
            (slen,) = cur.unpack("<i")
            cur.read(slen)
    res_mgr_raw = sec[res_start : cur.pos]

    (is_odd_job,) = cur.unpack("<i")
    if is_odd_job == 1:
        is_mission_save = True
    mission_text = None
    mission_replay = None
    if has_mission_area:
        mission_text = cur.read(8)
        (mission_replay,) = cur.unpack("<i")

    if cur.pos != len(sec):
        raise SaveFormatError(
            f"DE SCRIPTS section has {len(sec) - cur.pos} unparsed trailing bytes (parsed {cur.pos}/{len(sec)})."
        )

    b1 = Block01Scripts(
        var_space_size=var_space_size,
        script_space=script_space,
        fixed_middle=fixed_middle,
        main_script_size=main_sz,
        largest_mission_size=largest_mis,
        mission_count=n_mis,
        exclusive_mission_count=n_excl,
        max_mission_locals=max_loc,
        threads=threads,
        save_game_state_type=save_state_type,
        resource_manager_raw=res_mgr_raw,
        is_odd_job=is_odd_job,
        mission_text=mission_text,
        mission_replay_setting=mission_replay,
    )
    return b1, is_mission_save


def _parse_de_pools(sec: bytes, revision: int, is_mission_save: bool) -> Block02Pools:
    cur = _Cursor(sec)
    has_extra_entity_byte = revision >= DE_REVISION_41
    (n_peds,) = cur.unpack("<I")
    peds: list[SavedPed] = []

    for _ in range(n_peds):
        handle, model_id, ped_type = cur.unpack("<IiI")
        special_name = cur.read(9) if 290 <= model_id <= 299 else None
        (sz1,) = cur.unpack("<I")
        if sz1 != DE_PED_BODY_SIZE:
            raise SaveFormatError(f"Unexpected DE CPedSaveStructure size {sz1} (expected {DE_PED_BODY_SIZE}).")
        body = cur.read(sz1)
        extra_ped = cur.read(1)[0] if has_extra_entity_byte else 0

        px, py, pz, heading, health, armor = struct.unpack_from("<6f", body, 0)
        weapons_raw = body[24:388]
        created_by, cur_weapon, area_code = body[388], struct.unpack_from("<b", body, 389)[0], body[390]
        (last_enex,) = struct.unpack_from("<i", body, 392)
        melee_combo, melee_flags = body[396], body[397]
        ped_flags = body[400:420]
        de_tail_56 = body[420:476]

        player_ext_base = None
        wanted_mult = 1.0
        if ped_type == 0:
            (sz2,) = cur.unpack("<I")
            if sz2 != ANDROID_PLAYER_EXT_BODY_SIZE:
                raise SaveFormatError(
                    f"Unexpected DE PlayerExt size {sz2} (expected {ANDROID_PLAYER_EXT_BODY_SIZE})."
                )
            ext = cur.read(sz2)
            player_ext_base = ext[:132]
            (wanted_mult,) = struct.unpack_from("<f", ext, 132)

        peds.append(
            SavedPed(
                handle=handle,
                model_id=model_id,
                ped_type=ped_type,
                special_model_name=special_name,
                pos=(px, py, pz),
                heading=heading,
                health=health,
                armor=armor,
                weapons_raw=weapons_raw,
                created_by=created_by,
                current_weapon=cur_weapon,
                area_code=area_code,
                last_entry_exit=last_enex,
                melee_combo=melee_combo,
                melee_flags=melee_flags,
                ped_and_phys_flags=ped_flags,
                player_ext_base=player_ext_base,
                wanted_multiplier=wanted_mult,
                de_tail_56=de_tail_56,
                de_extra_byte=extra_ped,
            )
        )

    # Vehicle pool
    (n_veh,) = cur.unpack("<I")
    veh_start = cur.pos
    for _ in range(n_veh):
        _pool_idx, model_id, vsz = cur.unpack("<iiI")
        vbody = cur.read(vsz)
        created_by = vbody[72] if len(vbody) > 72 else 0
        if model_id not in VEHICLE_IDS_BIKE_BMX_BOAT and model_id not in VEHICLE_IDS_TRAIN:
            cur.read(24)
        if model_id in VEHICLE_IDS_TRAIN:
            cur.read(1)
            if created_by == 2:
                cur.read(1)
        # 5B DE vehicle field (1B + i32) + 36B driver & 8 passenger handles + optional rev41 trailing byte
        cur.read(41 + (1 if has_extra_entity_byte else 0))
    vehicles_raw = sec[veh_start : cur.pos]
    veh_tail = cur.unpack("<4i")

    gap22 = cur.read(DE_POOLS_GAP_SIZE)
    (extra_pool_flag,) = struct.unpack_from("<I", gap22, 18)

    if is_mission_save or extra_pool_flag != 0:
        return Block02Pools(
            peds=peds,
            objects=[],
            vehicle_count=n_veh,
            vehicles_raw=vehicles_raw,
            vehicle_tail_handles=veh_tail,
            is_mission_save=is_mission_save or extra_pool_flag != 0,
            de_pools_gap22=gap22,
            de_is_autosave_pool=True,
            de_autosave_post_gap_raw=sec[cur.pos :],
        )

    (n_objects,) = cur.unpack("<I")
    objects: list[SavedObject] = []
    for _ in range(n_objects):
        handle, model_id, osz = cur.unpack("<IiI")
        if osz != DE_OBJECT_BODY_SIZE:
            raise SaveFormatError(
                f"Unexpected DE CObjectSaveStructure size {osz} (expected {DE_OBJECT_BODY_SIZE})."
            )
        obody = cur.read(osz)
        extra_obj = cur.read(1)[0] if has_extra_entity_byte else 0
        head_32 = obody[:0x20]
        ent_lo, ent_hi = struct.unpack_from("<II", obody, 0x20)
        pad_28_29 = obody[0x28:0x2A]
        (obj_flags,) = struct.unpack_from("<I", obody, 0x2A)
        created_by = obody[0x2E]
        col_dmg = obody[0x2F]
        stored_col_dmg = obody[0x30]
        phys_flags = obody[0x31]
        (brain,) = struct.unpack_from("<h", obody, 0x32)
        de_tail_36 = obody[52:88]
        objects.append(
            SavedObject(
                handle=handle,
                model_id=model_id,
                head_32=head_32,
                entity_flags_lo=ent_lo,
                entity_flags_hi=ent_hi,
                object_flags=obj_flags,
                created_by=created_by,
                col_damage_effect=col_dmg,
                stored_col_damage_effect=stored_col_dmg,
                physical_flags=phys_flags,
                streamed_script_brain=brain,
                de_tail_36=de_tail_36,
                de_extra_byte=extra_obj,
                de_pad_28_29=pad_28_29,
            )
        )

    if cur.pos != len(sec):
        raise SaveFormatError(
            f"DE POOLS section has {len(sec) - cur.pos} unparsed trailing bytes (parsed {cur.pos}/{len(sec)})."
        )

    return Block02Pools(
        peds=peds,
        objects=objects,
        vehicle_count=n_veh,
        vehicles_raw=vehicles_raw,
        vehicle_tail_handles=veh_tail,
        is_mission_save=False,
        de_pools_gap22=gap22,
        de_is_autosave_pool=False,
    )


def _parse_de_save_bytes(data: bytes, revision: int) -> SavedSaveFile:
    """Parse a GTA: San Andreas - The Definitive Edition save file (.sav / .slot / Switch)."""
    if len(data) < 64:
        raise SaveFormatError(f"DE save file too small ({len(data)} bytes).")

    rev_repeat = struct.unpack_from("<I", data, 0x18)[0]
    if rev_repeat != revision:
        raise SaveFormatError(
            f"DE header revision mismatch: +0x04={revision} vs +0x18={rev_repeat}."
        )
    (timestamp_ticks,) = struct.unpack_from("<q", data, 0x1C)
    (key_len,) = struct.unpack_from("<I", data, 0x24)
    if key_len < 1 or key_len > 64 or 0x28 + key_len + 8 > len(data):
        raise SaveFormatError(f"Invalid DE header mission key length {key_len}.")
    header_key = data[0x28 : 0x28 + key_len]
    if header_key[-1] != 0:
        raise SaveFormatError("DE header mission key is not NUL-terminated.")

    ext_off = 0x28 + key_len
    rev_ext1, rev_ext2 = struct.unpack_from("<II", data, ext_off)
    if rev_ext1 != revision or rev_ext2 != revision:
        raise SaveFormatError(
            f"Unexpected DE San Andreas header extension ({rev_ext1}, {rev_ext2}); expected ({revision}, {revision})."
        )
    sections_start = ext_off + 8

    seal_stored = data[DE_SEAL_OFFSET : DE_SEAL_OFFSET + DE_SEAL_LENGTH]
    detected_variant = detect_de_seal(data)
    seal_valid = detected_variant is not None
    seal_variant = detected_variant or default_seal_variant_for_revision(revision)

    try:
        secs = locate_de_sections(data, sections_start)
    except DeContainerError as exc:
        raise SaveFormatError(str(exc)) from exc

    def _sec(name: str) -> bytes:
        s, e = secs[name]
        return data[s:e]

    # Validate METADATA container decompression so verify catches corrupt metadata too
    meta_raw = _sec("METADATA")
    try:
        decompress_ue_metadata(meta_raw)
    except DeContainerError as exc:
        raise SaveFormatError(str(exc)) from exc

    b0 = _parse_de_simple_vars(_sec("SIMPLE_VARIABLES"), header_key, timestamp_ticks)
    b1, is_mission_save = _parse_de_scripts(_sec("SCRIPTS"))
    b2 = _parse_de_pools(_sec("POOLS"), revision, is_mission_save)

    # Passthrough blocks identical to Classic PC/Android
    sec_to_block = {
        "GARAGES": 3,
        "GAMELOGIC": 4,
        "PATHS": 5,
        "PICKUPS": 6,
        "RESTART": 8,
        "ZONES": 10,
        "GANGS": 11,
        "CARGENERATORS": 12,
        "PLAYERINFO": 15,
        "SETPIECES": 17,
        "STREAMING": 18,
        "PEDTYPE": 19,
        "TAGS": 20,
        "IPLS": 21,
        "SHOPPING": 22,
        "STUNTJUMPS": 24,
        "ENTRYEXIT": 25,
        "RADIO": 26,
        "USER_3DMARKERS": 27,
    }
    raw_blocks: dict[int, bytes] = {7: b"", 13: b"", 14: b""}
    for name, blk_idx in sec_to_block.items():
        raw_blocks[blk_idx] = _sec(name)

    # RADAR (10,002 B = 250 * 40B + 2B tail)
    radar_sec = _sec("RADAR")
    if len(radar_sec) != DE_RADAR_BODY_SIZE:
        raise SaveFormatError(f"Unexpected DE RADAR size {len(radar_sec)} (expected {DE_RADAR_BODY_SIZE}).")
    radar_blips = [radar_sec[i * RADAR_BLIP_SIZE : (i + 1) * RADAR_BLIP_SIZE] for i in range(ANDROID_RADAR_BLIPS_V4)]
    de_radar_tail2 = radar_sec[ANDROID_RADAR_BLIPS_V4 * RADAR_BLIP_SIZE :]
    raw_blocks[9] = radar_sec[: ANDROID_RADAR_BLIPS_V4 * RADAR_BLIP_SIZE]

    # STATS (1,948 B -> canonical 1,940 B + extra int stat 343 + 4B tail)
    stats_sec = _sec("STATS")
    if len(stats_sec) != DE_STATS_BODY_SIZE:
        raise SaveFormatError(f"Unexpected DE STATS size {len(stats_sec)} (expected {DE_STATS_BODY_SIZE}).")
    (de_stats_extra_stat,) = struct.unpack_from("<i", stats_sec, 0x4C4)
    de_stats_tail4 = stats_sec[0x798:0x79C]
    raw_blocks[16] = stats_sec[:0x4C4] + stats_sec[0x4C8:0x798]

    # GANGWARS (128 B = u32(124) + 88B base + 8B mobile ext + 28B DE tail)
    gw_sec = _sec("GANGWARS")
    if len(gw_sec) < 4:
        raise SaveFormatError("DE GANGWARS section is truncated.")
    (gw_sz,) = struct.unpack_from("<I", gw_sec, 0)
    if gw_sz != DE_GANGWARS_BODY_SIZE or len(gw_sec) != 4 + gw_sz:
        raise SaveFormatError(
            f"Unexpected DE GANGWARS size {len(gw_sec)} (inner={gw_sz}, expected {4 + DE_GANGWARS_BODY_SIZE})."
        )
    gw_body = gw_sec[4:]
    gw_base = gw_body[:PC_GANGWARS_BODY_SIZE]
    gw_ext = gw_body[PC_GANGWARS_BODY_SIZE : PC_GANGWARS_BODY_SIZE + 8]
    de_gw_tail28 = gw_body[PC_GANGWARS_BODY_SIZE + 8 :]
    raw_blocks[23] = gw_sec

    # POSTEFFECTS (352 B = u32(348) + 348B)
    pe_sec = _sec("POSTEFFECTS")
    if len(pe_sec) < 4:
        raise SaveFormatError("DE POSTEFFECTS section is truncated.")
    (pe_sz,) = struct.unpack_from("<I", pe_sec, 0)
    if pe_sz != ANDROID_POSTEFFECTS_BODY_SIZE or len(pe_sec) != 4 + pe_sz:
        raise SaveFormatError(
            f"Unexpected DE POSTEFFECTS size {len(pe_sec)} (inner={pe_sz}, expected {4 + ANDROID_POSTEFFECTS_BODY_SIZE})."
        )
    post_effects = pe_sec[4:]

    # BRIEFS (20 entries: l1 + s1 + l2 + s2 + 6*i32 if l1 > 0 else i32 0)
    br_sec = _sec("BRIEFS")
    bcur = _Cursor(br_sec)
    de_briefs: list[tuple[bytes, bytes, tuple[int, ...]]] = []
    classic_briefs: list[tuple[bytes, tuple[int, ...]]] = []
    for _ in range(20):
        (l1,) = bcur.unpack("<i")
        if l1 > 0:
            if l1 > 128:
                raise SaveFormatError(f"Invalid DE BRIEFS key length {l1}.")
            s1 = bcur.read(l1)
            (l2,) = bcur.unpack("<i")
            if l2 < 0 or l2 > 128:
                raise SaveFormatError(f"Invalid DE BRIEFS table length {l2}.")
            s2 = bcur.read(l2)
            nums = bcur.unpack("<6i")
            de_briefs.append((s1, s2, nums))
            classic_briefs.append((s1, nums))
        else:
            de_briefs.append((b"", b"", (-1, -1, -1, -1, -1, -1)))
            classic_briefs.append((b"", (-1, -1, -1, -1, -1, -1)))
    if bcur.pos != len(br_sec):
        raise SaveFormatError(f"DE BRIEFS section has {len(br_sec) - bcur.pos} unparsed trailing bytes.")

    has_searchlights = "SEARCHLIGHTS" in secs
    searchlights_raw = _sec("SEARCHLIGHTS") if has_searchlights else b"\x00"

    return SavedSaveFile(
        platform="de",
        pc_version=None,
        android_layout=None,
        android_format_version=None,
        file_size=len(data),
        checksum_stored=0,
        checksum_computed=0,
        block00=b0,
        block01=b1,
        block02=b2,
        raw_blocks=raw_blocks,
        radar_blips=radar_blips,
        gang_wars_base=gw_base,
        gang_wars_mobile_ext=gw_ext,
        post_effects_raw=post_effects,
        briefs=classic_briefs,
        de_revision=revision,
        de_seal_variant=seal_variant,
        de_seal_stored=seal_stored,
        de_seal_valid=seal_valid,
        de_metadata_raw=meta_raw,
        de_radar_tail2=de_radar_tail2,
        de_stats_extra_stat=de_stats_extra_stat,
        de_stats_tail4=de_stats_tail4,
        de_gangwars_tail28=de_gw_tail28,
        de_briefs=de_briefs,
        de_has_searchlights=has_searchlights,
        de_searchlights_raw=searchlights_raw,
    )


def parse_save_bytes(data: bytes) -> SavedSaveFile:
    """Parse raw bytes of a Classic PC, Classic Android, or Definitive Edition GTA:SA save file."""
    # Tolerate trailing CRLF added by broken text-mode git checkouts/transfers of 195,000-byte Android saves
    if len(data) == 195_002 and data.endswith(b"\r\n"):
        data = data[:-2]

    if len(data) < 64:
        raise SaveFormatError(f"File too small to be a GTA:SA save ({len(data)} bytes).")

    platform, plat_ver = detect_platform(data)
    if platform == "de":
        assert plat_ver is not None
        return _parse_de_save_bytes(data, plat_ver)

    if len(data) < 512:
        raise SaveFormatError(f"File too small to be a Classic GTA:SA save ({len(data)} bytes).")

    android_ver = plat_ver
    csum_stored = struct.unpack_from("<I", data, len(data) - 4)[0]
    csum_computed = compute_checksum(data)

    cur = _Cursor(data)
    b0 = _parse_block00(cur, platform)
    b1, is_mission_save = _parse_block01(cur, platform)
    b2, android_layout = _parse_block02(cur, platform, is_mission_save)
    raw_blocks, radar_blips, gw_base, gw_ext, post_effects, briefs = _read_fixed_or_counted_blocks(
        cur, platform, android_ver
    )

    pc_version: PcVersion | None = None
    if platform == "pc":
        if b1.main_script_size == PC_V2_MAIN_SIZE:
            pc_version = "2.0"
        elif b1.main_script_size == PC_V1_MAIN_SIZE:
            pc_version = "1.0"
        else:
            # Fallback to version ID if custom/unusual main_script_size
            pc_version = "2.0" if b0.version_id in (0xFD148DF6, 0x5D31CC22) else "1.0"

    return SavedSaveFile(
        platform=platform,
        pc_version=pc_version,
        android_layout=android_layout,
        android_format_version=android_ver,
        file_size=len(data),
        checksum_stored=csum_stored,
        checksum_computed=csum_computed,
        block00=b0,
        block01=b1,
        block02=b2,
        raw_blocks=raw_blocks,
        radar_blips=radar_blips,
        gang_wars_base=gw_base,
        gang_wars_mobile_ext=gw_ext,
        post_effects_raw=post_effects,
        briefs=briefs,
    )


def parse_save_file(path: str | Path) -> SavedSaveFile:
    """Load and parse a GTA: San Andreas save file from disk."""
    return parse_save_bytes(Path(path).read_bytes())
