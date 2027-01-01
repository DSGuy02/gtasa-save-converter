"""Bidirectional GTA: San Andreas save file conversion engine (Classic PC <-> Classic Android <-> Definitive Edition)."""
from __future__ import annotations

import copy
import datetime
import functools
import hashlib
import json
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from .constants import (
    ANDROID_RADAR_BLIPS_V4,
    ANDROID_VERSION_ID_V4,
    DE_MAIN_SIZE_R33,
    DE_MAIN_SIZE_R41,
    DE_REVISION_33,
    DE_REVISION_41,
    DE_VAR_SPACE_SIZE_R33,
    DE_VAR_SPACE_SIZE_R41,
    DEFAULT_PC_V1_VERSION_ID,
    DEFAULT_PC_V2_VERSION_ID,
    PC_RADAR_BLIPS,
    RADAR_BLIP_SIZE,
)
from .de_container import (
    DeContainerError,
    DeSymbolTable,
    build_symbol_global_segments,
    build_symbol_label_anchors,
    datetime_to_fdatetime,
    decompress_ue_metadata,
    default_seal_variant_for_revision,
    detect_de_seal,
    fdatetime_to_datetime,
    load_bundled_de_metadata,
    load_bundled_de_symbol_table,
    map_ip_via_anchors,
    parse_de_symbol_table,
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
    SealVariant,
    SystemTime,
)
from .parser import SaveFormatError, compute_checksum, parse_save_bytes, parse_save_file
from .serializer import serialize_save_bytes, write_save_file


class ConversionError(ValueError):
    """Raised when a save cannot be safely converted (e.g., mid-mission checkpoint save to PC)."""


@dataclass
class ConversionResult:
    save: SavedSaveFile
    raw_bytes: bytes
    source_platform: Platform
    target_platform: Platform
    warnings: list[str] = field(default_factory=list)
    stats: dict[str, int | str] = field(default_factory=dict)


@functools.lru_cache(maxsize=1)
def load_mappings() -> dict:
    data_path = Path(__file__).parent / "data" / "mappings.json"
    return json.loads(data_path.read_text(encoding="utf-8"))


def _lookup_ip_runs(runs: list[list[int]], ip: int) -> int | None:
    lo, hi = 0, len(runs) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        s, e, d = runs[mid]
        if ip < s:
            hi = mid - 1
        elif ip > e:
            lo = mid + 1
        else:
            return ip + d
    return None


def _encode_android_utf16_name(key: str) -> bytes:
    """Encode GXT mission key into 200-byte GxtChar[100] buffer (24-char limit, UTF-16LE)."""
    clean = key[:23]
    buf = bytearray(200)
    encoded = clean.encode("utf-16le")
    buf[: len(encoded)] = encoded
    return bytes(buf)


def _encode_pc_ansi_name(title: str) -> bytes:
    """Encode display title into 100-byte PC save name buffer (GXT bracket mapping)."""
    # PC GTA:SA stores '[' as '(', ']' as ')', '*' as ']' in GXT strings
    gxt_text = title.replace("]", ")").replace("[", "(").replace("*", "]")
    raw = gxt_text.encode("latin1", errors="replace")[:99]
    return raw + b"\x00" * (100 - len(raw))


def _translate_script_space_pc_to_android(pc_space: bytes, game_time_ms: int, m: dict) -> bytes:
    """Remap 43,808-byte PC ScriptSpace -> 49,212-byte Android ScriptSpace."""
    mob_hdr = m["scm_headers"]["android"]
    mob_size = mob_hdr["var_space_size"]
    if len(pc_space) != m["scm_headers"]["pc_v1"]["var_space_size"]:
        raise ConversionError(
            f"Non-standard PC ScriptSpace size {len(pc_space)} bytes (expected 43808). "
            "Saves created with modified main.scm scripts are not supported."
        )

    out = bytearray(mob_size)
    out[:8] = bytes.fromhex(mob_hdr["script_space_header_hex"])

    # 1. Initialize verified Mobile-only static startup globals (ms_skip table 0x1798..0x2cdc)
    for off, val in m["mobile_startup_globals"]:
        struct.pack_into("<i", out, off, val)
    struct.pack_into("<I", out, m["mobile_gametime_global_offset"], game_time_ms & 0xFFFFFFFF)

    # 2. Copy all 10,893 mapped PC global cells via verified 1-to-1 contiguous segments
    for pc_start, pc_end, delta in m["global_segments"]:
        mob_start = pc_start + delta
        length = pc_end - pc_start + 4
        out[mob_start : mob_start + length] = pc_space[pc_start : pc_start + length]

    return bytes(out)


def _translate_script_space_android_to_pc(mob_space: bytes, m: dict) -> bytes:
    """Remap 49,212-byte Android ScriptSpace -> 43,808-byte PC ScriptSpace."""
    pc_hdr = m["scm_headers"]["pc_v1"]
    pc_size = pc_hdr["var_space_size"]
    if len(mob_space) != m["scm_headers"]["android"]["var_space_size"]:
        raise ConversionError(
            f"Non-standard Android ScriptSpace size {len(mob_space)} bytes (expected 49212). "
            "Saves created with modified mainV1.scm scripts are not supported."
        )

    out = bytearray(pc_size)
    out[:8] = bytes.fromhex(pc_hdr["script_space_header_hex"])

    for pc_start, pc_end, delta in m["global_segments"]:
        mob_start = pc_start + delta
        length = pc_end - pc_start + 4
        out[pc_start : pc_start + length] = mob_space[mob_start : mob_start + length]

    return bytes(out)


def _pc_ip_to_v1(ip: int, pc_version: PcVersion, m: dict) -> int:
    if pc_version == "1.0" or ip == 0:
        return ip
    shift = m["pc_v1_to_v2_ip_shift"]
    threshold_v2 = shift["threshold"] + shift["delta"]  # 0xE9BB - 21 = 0xE9A6
    return ip - shift["delta"] if ip >= threshold_v2 else ip


def _v1_ip_to_pc(ip: int, target_pc_version: PcVersion, m: dict) -> int:
    if target_pc_version == "1.0" or ip == 0:
        return ip
    shift = m["pc_v1_to_v2_ip_shift"]
    return ip + shift["delta"] if ip >= shift["threshold"] else ip


def _make_idle_ms_skip_thread(
    handle: int,
    game_time_ms: int,
    m: dict,
    idle_ip: int | None = None,
) -> ScriptThread:
    """Construct an authentic idle Mobile/DE `ms_skip` thread."""
    flags_tail = bytearray(28)
    flags_tail[0] = 1                                       # bActive = true
    flags_tail[5] = 0xFF                                    # ScriptBrainType = -1
    struct.pack_into("<I", flags_tail, 8, game_time_ms & 0xFFFFFFFF)  # ActivateTime (wakeAtMs)
    return ScriptThread(
        handle=handle,
        streamed_script_index=-1,
        p_next=0,
        p_prev=0,
        name="ms_skip",
        raw_name=b"ms_skip\x00",
        base_ip=0,
        current_ip=0,
        return_stack=[0] * 8,
        stack_depth=0,
        locals=[0] * 40,
        timers=[game_time_ms & 0xFFFFFFFF, game_time_ms & 0xFFFFFFFF],
        flags_tail=bytes(flags_tail),
        relative_ip=idle_ip if idle_ip is not None else m["ms_skip_idle_ip"],
        relative_return_stack=[0] * 8,
    )


def _remap_thread_locals_pc_to_mob(name: str, pc_locals: list[int], m: dict) -> list[int]:
    mob_locals = [0] * 40
    remap = m["thread_local_remaps"].get(name.lower())
    if remap:
        for src_i, dst_i in remap["pc_to_mob"]:
            if src_i < len(pc_locals):
                mob_locals[dst_i] = pc_locals[src_i]
        for dst_i, default_u32 in remap.get("mob_extra_defaults", []):
            # Convert uint32 bit pattern to signed int32
            mob_locals[dst_i] = struct.unpack("<i", struct.pack("<I", default_u32))[0]
    else:
        for i in range(min(32, len(pc_locals))):
            mob_locals[i] = pc_locals[i]
    return mob_locals


def _remap_thread_locals_mob_to_pc(name: str, mob_locals: list[int], m: dict) -> list[int]:
    pc_locals = [0] * 32
    remap = m["thread_local_remaps"].get(name.lower())
    if remap:
        for pc_i, mob_i in remap["pc_to_mob"]:
            if mob_i < len(mob_locals):
                pc_locals[pc_i] = mob_locals[mob_i]
    else:
        for i in range(min(32, len(mob_locals))):
            pc_locals[i] = mob_locals[i]
    return pc_locals


def convert_pc_to_android(
    save: SavedSaveFile,
    android_layout: AndroidLayout = "2.10",
    add_ms_skip: bool = True,
) -> ConversionResult:
    """Convert a parsed PC (v1.0 or v2.0) save to an Android (non-Definitive) save."""
    if save.platform != "pc":
        raise ConversionError("Input save is not a classic PC save file.")
    m = load_mappings()
    warnings: list[str] = []
    pc_ver: PcVersion = save.pc_version or "1.0"
    game_time_ms = save.block00.game_time_ms

    # --- Block 0: SimpleVars ---
    last_key = save.last_mission_key.strip().upper()
    if not last_key:
        # Try reverse lookup from English title, else stock fallback "ITBEG"
        rev_gxt = {v.lower(): k for k, v in m["gxt_key_to_title"].items()}
        last_key = rev_gxt.get(save.block00.save_name.strip().lower(), "ITBEG")
    b0 = Block00SimpleVars(
        version_id=ANDROID_VERSION_ID_V4,
        save_name=last_key,
        raw_save_name=_encode_android_utf16_name(last_key),
        common_middle=save.block00.common_middle,
        ciney_cam_help=save.block00.ciney_cam_help,
        waypoint_blip=save.block00.waypoint_blip,
        quit_enter_car_help=save.block00.quit_enter_car_help,
        taxi_nitro_cheat=save.block00.taxi_nitro_cheat,
        pimp_cheat=save.block00.pimp_cheat,
        android_prefs_raw=None,  # Serializer emits clean stock defaults
        cp_index=0,
    )

    # --- Block 1: CTheScripts ---
    mob_hdr = m["scm_headers"]["android"]
    mob_space = _translate_script_space_pc_to_android(save.block01.script_space, game_time_ms, m)
    mob_fixed_mid = save.block01.with_on_mission_flag_offset(mob_hdr["on_mission_flag_offset"])

    ip_runs = m["ip_pc1_to_mob_runs"]
    mob_idle = m["mob_thread_idle_ip"]
    mob_threads: list[ScriptThread] = []
    used_handles: set[int] = set()
    ip_exact_count = 0
    ip_fallback_count = 0

    for thr in save.block01.threads:
        if thr.is_mission:
            raise ConversionError(f"PC save contains active mission thread {thr.name!r}; save outside missions first.")
        tname_l = thr.name.lower()
        v1_ip = _pc_ip_to_v1(thr.relative_ip, pc_ver, m)
        mapped_ip = _lookup_ip_runs(ip_runs, v1_ip)
        new_stack_depth = thr.stack_depth
        new_rel_ret = [0] * 8

        if mapped_ip is not None:
            ip_exact_count += 1
            for si in range(min(thr.stack_depth, 8)):
                ret_ip = thr.relative_return_stack[si]
                if ret_ip == 0:
                    continue
                v1_ret = _pc_ip_to_v1(ret_ip, pc_ver, m)
                m_ret = _lookup_ip_runs(ip_runs, v1_ret)
                if m_ret is None:
                    if tname_l in mob_idle:
                        warnings.append(
                            f"Thread {thr.name!r} return address 0x{ret_ip:x} had no exact Mobile match; "
                            f"reset thread to Mobile idle loop 0x{mob_idle[tname_l]:x}."
                        )
                        mapped_ip = mob_idle[tname_l]
                        new_stack_depth = 0
                        new_rel_ret = [0] * 8
                        ip_fallback_count += 1
                        break
                    raise ConversionError(f"Unmapped return IP 0x{ret_ip:x} in thread {thr.name!r}.")
                new_rel_ret[si] = m_ret
        else:
            if tname_l in mob_idle:
                mapped_ip = mob_idle[tname_l]
                new_stack_depth = 0
                ip_fallback_count += 1
                warnings.append(
                    f"Thread {thr.name!r} IP 0x{thr.relative_ip:x} is inside a platform-specific branch; "
                    f"reset to Mobile idle loop 0x{mapped_ip:x}."
                )
            else:
                raise ConversionError(
                    f"Unrecognized or modded thread {thr.name!r} at IP 0x{thr.relative_ip:x} "
                    "(not present in vanilla PC main.scm)."
                )

        used_handles.add(thr.handle & 0x7FFF)
        mob_threads.append(
            ScriptThread(
                handle=thr.handle,
                streamed_script_index=-1,
                p_next=0,
                p_prev=0,
                name=thr.name,
                raw_name=thr.raw_name,
                base_ip=0,
                current_ip=0,
                return_stack=[0] * 8,
                stack_depth=new_stack_depth,
                locals=_remap_thread_locals_pc_to_mob(thr.name, thr.locals, m),
                timers=list(thr.timers),
                flags_tail=thr.flags_tail,
                relative_ip=mapped_ip,
                relative_return_stack=new_rel_ret,
            )
        )

    if add_ms_skip and not any(t.name.lower() == "ms_skip" for t in mob_threads):
        free_handle = next((h for h in range(95, -1, -1) if h not in used_handles), 94)
        mob_threads.append(_make_idle_ms_skip_thread(free_handle, game_time_ms, m))

    b1 = Block01Scripts(
        var_space_size=mob_hdr["var_space_size"],
        script_space=mob_space,
        fixed_middle=mob_fixed_mid,
        main_script_size=mob_hdr["main_script_size"],
        largest_mission_size=mob_hdr["largest_mission_size"],
        mission_count=mob_hdr["mission_count"],
        exclusive_mission_count=mob_hdr["exclusive_mission_count"],
        max_mission_locals=mob_hdr["max_mission_locals"],
        threads=mob_threads,
        save_game_state_type=6,  # eNormalSave (verified from Android script.h)
        resource_manager_raw=b"\x00\x00",
        is_odd_job=0,
    )

    # --- Block 2: CPools ---
    player_handle = save.block02.peds[0].handle if save.block02.peds else 1
    mob_peds = [copy.deepcopy(p) for p in save.block02.peds]
    for p in mob_peds:
        p.wanted_multiplier = 1.0
    mob_objs = [copy.deepcopy(o) for o in save.block02.objects]
    for o in mob_objs:
        o.entity_flags_hi = 0
        o.streamed_script_brain = -1

    b2 = Block02Pools(
        peds=mob_peds,
        objects=mob_objs,
        vehicle_count=0,
        vehicles_raw=b"",
        vehicle_tail_handles=(-1, 3, player_handle, -1),
        is_mission_save=False,
    )

    # --- Block 9: CRadar (175 -> 250 blips) ---
    mob_blips = list(save.radar_blips[:PC_RADAR_BLIPS])
    while len(mob_blips) < ANDROID_RADAR_BLIPS_V4:
        mob_blips.append(b"\x00" * RADAR_BLIP_SIZE)

    # --- Block 28: CPostEffects & SaveBriefs ---
    post_effects = bytes.fromhex(m["post_effects_default_hex"])
    empty_briefs = [(b"", (-1, -1, -1, -1, -1, -1))] * 20

    raw_blocks = {k: v for k, v in save.raw_blocks.items()}
    raw_blocks[9] = b"".join(mob_blips)

    out_save = SavedSaveFile(
        platform="android",
        pc_version=None,
        android_layout=android_layout,
        android_format_version=4,
        file_size=0,
        checksum_stored=0,
        checksum_computed=0,
        block00=b0,
        block01=b1,
        block02=b2,
        raw_blocks=raw_blocks,
        radar_blips=mob_blips,
        gang_wars_base=save.gang_wars_base,
        gang_wars_mobile_ext=b"\x00\x00\x00\x00\xff\xff\xff\xff",
        post_effects_raw=post_effects,
        briefs=empty_briefs,
    )
    raw_bytes = serialize_save_bytes(out_save)
    csum = compute_checksum(raw_bytes)
    out_save.file_size = len(raw_bytes)
    out_save.checksum_stored = csum
    out_save.checksum_computed = csum

    return ConversionResult(
        save=out_save,
        raw_bytes=raw_bytes,
        source_platform="pc",
        target_platform="android",
        warnings=warnings,
        stats={
            "source_pc_version": pc_ver,
            "target_android_layout": android_layout,
            "threads_converted": len(mob_threads),
            "ips_exact": ip_exact_count,
            "ips_fallback": ip_fallback_count,
            "objects_converted": len(mob_objs),
            "output_bytes": len(raw_bytes),
        },
    )


def convert_android_to_pc(
    save: SavedSaveFile,
    pc_version: PcVersion = "1.0",
    save_timestamp: datetime.datetime | None = None,
) -> ConversionResult:
    """Convert a parsed Android (non-Definitive) save to a classic PC (v1.0 or v2.0) save."""
    if save.platform != "android":
        raise ConversionError("Input save is not an Android mobile save file.")

    # Reject Android mid-mission / checkpoint saves (PC engine has no checkpoint/mid-mission save format)
    if save.block02.is_mission_save or save.block01.is_odd_job == 1 or any(t.is_mission for t in save.block01.threads):
        raise ConversionError(
            "This Android save is a mid-mission / checkpoint / autosave (e.g., GTASAsf9.b or GTASAsf10.b). "
            "Classic PC GTA: San Andreas only supports normal safehouse saves outside of missions. "
            "Please save at a safehouse on Android (slots 1-8) and convert that save instead."
        )

    m = load_mappings()
    warnings: list[str] = []

    # --- Block 0: SimpleVars ---
    ver_id = DEFAULT_PC_V1_VERSION_ID if pc_version == "1.0" else DEFAULT_PC_V2_VERSION_ID
    gxt_key = (save.block00.save_name or save.last_mission_key or "ITBEG").strip().upper()
    pc_title = m["gxt_key_to_title"].get(gxt_key)
    if not pc_title:
        pc_title = m["gxt_key_to_title"].get(save.last_mission_key.strip().upper(), gxt_key)

    ts = save_timestamp or datetime.datetime.now()
    # SYSTEMTIME wDayOfWeek: 0=Sunday..6=Saturday
    dow = (ts.weekday() + 1) % 7
    sys_time = SystemTime(
        year=ts.year,
        month=ts.month,
        day_of_week=dow,
        day=ts.day,
        hour=ts.hour,
        minute=ts.minute,
        second=ts.second,
        milliseconds=ts.microsecond // 1000,
    )

    waypoint_blip = save.block00.waypoint_blip
    if waypoint_blip != 0 and (waypoint_blip & 0xFFFF) >= PC_RADAR_BLIPS:
        warnings.append(
            f"Cleared active map waypoint (blip slot {waypoint_blip & 0xFFFF} exceeds PC's 175-blip limit)."
        )
        waypoint_blip = 0

    b0 = Block00SimpleVars(
        version_id=ver_id,
        save_name=pc_title,
        raw_save_name=_encode_pc_ansi_name(pc_title),
        common_middle=save.block00.common_middle,
        ciney_cam_help=save.block00.ciney_cam_help,
        waypoint_blip=waypoint_blip,
        quit_enter_car_help=save.block00.quit_enter_car_help,
        taxi_nitro_cheat=save.block00.taxi_nitro_cheat,
        pimp_cheat=save.block00.pimp_cheat,
        system_time=sys_time,
    )

    # --- Block 1: CTheScripts ---
    pc_hdr_key = "pc_v1" if pc_version == "1.0" else "pc_v2"
    pc_hdr = m["scm_headers"][pc_hdr_key]
    pc_space = _translate_script_space_android_to_pc(save.block01.script_space, m)
    pc_fixed_mid = save.block01.with_on_mission_flag_offset(pc_hdr["on_mission_flag_offset"])

    ip_runs = m["ip_mob_to_pc1_runs"]
    pc_idle = m["pc_thread_idle_ip"]
    mob_only = set(m["mobile_only_threads"])

    pc_threads: list[ScriptThread] = []
    ip_exact_count = 0
    ip_fallback_count = 0
    dropped_threads: list[str] = []

    for thr in save.block01.threads:
        tname_l = thr.name.lower()
        if tname_l in mob_only:
            dropped_threads.append(thr.name)
            continue
        if thr.is_external:
            dropped_threads.append(f"{thr.name}(streamed:{thr.streamed_script_index})")
            warnings.append(f"Dropped Android streamed script thread {thr.name!r} (not persisted in PC saves).")
            continue

        mapped_v1 = _lookup_ip_runs(ip_runs, thr.relative_ip)
        new_stack_depth = thr.stack_depth
        new_rel_ret = [0] * 8

        if mapped_v1 is not None:
            ip_exact_count += 1
            for si in range(min(thr.stack_depth, 8)):
                ret_ip = thr.relative_return_stack[si]
                if ret_ip == 0:
                    continue
                r_v1 = _lookup_ip_runs(ip_runs, ret_ip)
                if r_v1 is None:
                    if tname_l in pc_idle:
                        warnings.append(
                            f"Thread {thr.name!r} return address 0x{ret_ip:x} had no exact PC match; "
                            f"reset thread to PC idle loop 0x{pc_idle[tname_l]:x}."
                        )
                        mapped_v1 = pc_idle[tname_l]
                        new_stack_depth = 0
                        new_rel_ret = [0] * 8
                        ip_fallback_count += 1
                        break
                    raise ConversionError(f"Unmapped return IP 0x{ret_ip:x} in thread {thr.name!r}.")
                new_rel_ret[si] = _v1_ip_to_pc(r_v1, pc_version, m)
        else:
            if tname_l in pc_idle:
                mapped_v1 = pc_idle[tname_l]
                new_stack_depth = 0
                ip_fallback_count += 1
                warnings.append(
                    f"Thread {thr.name!r} IP 0x{thr.relative_ip:x} is inside a Mobile-specific branch; "
                    f"reset to PC idle loop 0x{mapped_v1:x}."
                )
            else:
                raise ConversionError(
                    f"Unrecognized or modded Mobile thread {thr.name!r} at IP 0x{thr.relative_ip:x}."
                )

        mapped_ip = _v1_ip_to_pc(mapped_v1, pc_version, m)
        pc_threads.append(
            ScriptThread(
                handle=thr.handle,
                streamed_script_index=-1,
                p_next=0,
                p_prev=0,
                name=thr.name,
                raw_name=thr.raw_name,
                base_ip=0,
                current_ip=0,
                return_stack=[0] * 8,
                stack_depth=new_stack_depth,
                locals=_remap_thread_locals_mob_to_pc(thr.name, thr.locals, m),
                timers=list(thr.timers),
                flags_tail=thr.flags_tail,
                relative_ip=mapped_ip,
                relative_return_stack=new_rel_ret,
            )
        )

    b1 = Block01Scripts(
        var_space_size=pc_hdr["var_space_size"],
        script_space=pc_space,
        fixed_middle=pc_fixed_mid,
        main_script_size=pc_hdr["main_script_size"],
        largest_mission_size=pc_hdr["largest_mission_size"],
        mission_count=pc_hdr["mission_count"],
        exclusive_mission_count=pc_hdr["exclusive_mission_count"],
        max_mission_locals=pc_hdr["max_mission_locals"],
        threads=pc_threads,
    )

    # --- Block 2: CPools ---
    # Classic PC CPools::SavePedPool only stores PEDTYPE_PLAYER1 (ped_type == 0)
    pc_peds = [copy.deepcopy(p) for p in save.block02.peds if p.ped_type == 0]
    if not pc_peds:
        raise ConversionError("Android save contains no Player1 ped record in Block 2.")
    if len(pc_peds) < len(save.block02.peds):
        warnings.append(
            f"Omitted {len(save.block02.peds) - len(pc_peds)} non-player world ped(s) (PC only saves Player1)."
        )
    if save.block02.vehicle_count > 0:
        warnings.append(
            f"Omitted {save.block02.vehicle_count} loose world vehicle(s) (PC does not save loose street vehicles; "
            "all garage vehicles in Block 3 are fully preserved)."
        )
    pc_objs = [copy.deepcopy(o) for o in save.block02.objects]
    b2 = Block02Pools(peds=pc_peds, objects=pc_objs)

    # --- Block 9: CRadar (250 -> 175 blips) ---
    pc_blips = list(save.radar_blips[:PC_RADAR_BLIPS])
    while len(pc_blips) < PC_RADAR_BLIPS:
        pc_blips.append(b"\x00" * RADAR_BLIP_SIZE)
    dropped_active_blips = 0
    for blip in save.radar_blips[PC_RADAR_BLIPS:]:
        flags = struct.unpack_from("<H", blip, 37)[0]
        if flags & 0x0002:  # bit 1 = slot in use
            dropped_active_blips += 1
    if dropped_active_blips > 0:
        warnings.append(
            f"{dropped_active_blips} active radar blip(s) in Mobile slots 175..249 could not fit in PC's 175 blip slots."
        )

    raw_blocks = {k: v for k, v in save.raw_blocks.items()}
    raw_blocks[9] = b"".join(pc_blips)

    out_save = SavedSaveFile(
        platform="pc",
        pc_version=pc_version,
        android_layout=None,
        android_format_version=None,
        file_size=0,
        checksum_stored=0,
        checksum_computed=0,
        block00=b0,
        block01=b1,
        block02=b2,
        raw_blocks=raw_blocks,
        radar_blips=pc_blips,
        gang_wars_base=save.gang_wars_base,
    )
    raw_bytes = serialize_save_bytes(out_save)
    csum = compute_checksum(raw_bytes)
    out_save.file_size = len(raw_bytes)
    out_save.checksum_stored = csum
    out_save.checksum_computed = csum

    return ConversionResult(
        save=out_save,
        raw_bytes=raw_bytes,
        source_platform="android",
        target_platform="pc",
        warnings=warnings,
        stats={
            "source_android_layout": save.android_layout or "2.10",
            "target_pc_version": pc_version,
            "threads_converted": len(pc_threads),
            "threads_dropped": len(dropped_threads),
            "ips_exact": ip_exact_count,
            "ips_fallback": ip_fallback_count,
            "objects_converted": len(pc_objs),
            "output_bytes": len(raw_bytes),
        },
    )


def convert_pc_version(save: SavedSaveFile, target_pc_version: PcVersion) -> ConversionResult:
    """Convert between classic PC v1.0 and PC v2.0."""
    if save.platform != "pc":
        raise ConversionError("Input save is not a classic PC save file.")
    m = load_mappings()
    src_ver: PcVersion = save.pc_version or "1.0"
    out = copy.deepcopy(save)
    out.pc_version = target_pc_version
    out.block00.version_id = DEFAULT_PC_V1_VERSION_ID if target_pc_version == "1.0" else DEFAULT_PC_V2_VERSION_ID
    hdr = m["scm_headers"]["pc_v1" if target_pc_version == "1.0" else "pc_v2"]
    out.block01.main_script_size = hdr["main_script_size"]

    if src_ver != target_pc_version:
        for thr in out.block01.threads:
            v1_ip = _pc_ip_to_v1(thr.relative_ip, src_ver, m)
            thr.relative_ip = _v1_ip_to_pc(v1_ip, target_pc_version, m)
            for i in range(min(thr.stack_depth, 8)):
                if thr.relative_return_stack[i]:
                    v1_r = _pc_ip_to_v1(thr.relative_return_stack[i], src_ver, m)
                    thr.relative_return_stack[i] = _v1_ip_to_pc(v1_r, target_pc_version, m)

    raw_bytes = serialize_save_bytes(out)
    csum = compute_checksum(raw_bytes)
    out.file_size = len(raw_bytes)
    out.checksum_stored = csum
    out.checksum_computed = csum
    return ConversionResult(
        save=out,
        raw_bytes=raw_bytes,
        source_platform="pc",
        target_platform="pc",
        stats={"source_pc_version": src_ver, "target_pc_version": target_pc_version, "output_bytes": len(raw_bytes)},
    )


# ---------------------------------------------------------------------------
# Definitive Edition (DE) conversion engine
# ---------------------------------------------------------------------------

@dataclass
class _DeTargetProfile:
    revision: int
    version_id: int
    seal_variant: SealVariant
    has_searchlights: bool
    searchlights_raw: bytes
    metadata_raw: bytes
    var_space_size: int
    script_space_header: bytes
    on_mission_flag_offset: int
    main_script_size: int
    largest_mission_size: int
    mission_count: int
    exclusive_mission_count: int
    max_mission_locals: int
    ped_tail56: bytes
    obj_tail36: bytes
    pools_gap22: bytes
    radar_tail2: bytes
    gangwars_tail28: bytes
    simple_prefs_15: bytes
    post_effects_default: bytes
    known_rev_kind: Literal["41", "33", "custom"]
    symbol_table: DeSymbolTable | None = None


def _parse_save_symbol_table(save: SavedSaveFile) -> DeSymbolTable:
    if not save.de_metadata_raw:
        raise ConversionError("Definitive Edition save missing METADATA symbol table.")
    try:
        text = decompress_ue_metadata(save.de_metadata_raw)
        sha = hashlib.sha256(save.de_metadata_raw).hexdigest()
        return parse_de_symbol_table(
            text,
            save.block01.var_space_size,
            save.block01.main_script_size,
            metadata_sha256=sha,
        )
    except DeContainerError as exc:
        raise ConversionError(f"Failed to parse DE METADATA symbol table: {exc}") from exc


def _resolve_de_target_profile(
    de_revision: int,
    de_template: str | Path | SavedSaveFile | None,
    m: dict,
) -> _DeTargetProfile:
    defs = m["de_defaults"]
    if de_template is not None:
        tmpl = de_template if isinstance(de_template, SavedSaveFile) else parse_save_file(de_template)
        if tmpl.platform != "de":
            raise ConversionError(
                f"--de-template must be a GTA:SA Definitive Edition save file (got {tmpl.platform!r})."
            )
        if not tmpl.de_metadata_raw:
            raise ConversionError("DE template save is missing its METADATA section.")
        rev = tmpl.de_revision if tmpl.de_revision is not None else DE_REVISION_41
        vs = tmpl.block01.var_space_size
        msz = tmpl.block01.main_script_size
        if vs == DE_VAR_SPACE_SIZE_R41 and msz == DE_MAIN_SIZE_R41:
            known: Literal["41", "33", "custom"] = "41"
            sym = None
        elif vs == DE_VAR_SPACE_SIZE_R33 and msz == DE_MAIN_SIZE_R33:
            known = "33"
            sym = None
        else:
            known = "custom"
            sym = _parse_save_symbol_table(tmpl)

        ped_tail = (
            tmpl.block02.peds[0].de_tail_56
            if (tmpl.block02.peds and tmpl.block02.peds[0].de_tail_56)
            else bytes.fromhex(defs["ped_tail56_hex"])
        )
        obj_tail = (
            tmpl.block02.objects[0].de_tail_36
            if (tmpl.block02.objects and tmpl.block02.objects[0].de_tail_36)
            else bytes.fromhex(defs["obj_tail36_hex"])
        )
        # Ensure gap22 has extra_pool_flag=0 so converted normal saves never emit autosave flag
        if tmpl.block02.de_pools_gap22 and not tmpl.block02.de_is_autosave_pool:
            gap22 = tmpl.block02.de_pools_gap22
        else:
            gap22 = bytes.fromhex(defs["pools_gap22_hex"])

        return _DeTargetProfile(
            revision=rev,
            version_id=tmpl.block00.version_id,
            seal_variant=tmpl.de_seal_variant or default_seal_variant_for_revision(rev),
            has_searchlights=tmpl.de_has_searchlights,
            searchlights_raw=tmpl.de_searchlights_raw,
            metadata_raw=tmpl.de_metadata_raw,
            var_space_size=vs,
            script_space_header=tmpl.block01.script_space[:8],
            on_mission_flag_offset=tmpl.block01.on_mission_flag_offset,
            main_script_size=msz,
            largest_mission_size=tmpl.block01.largest_mission_size,
            mission_count=tmpl.block01.mission_count,
            exclusive_mission_count=tmpl.block01.exclusive_mission_count,
            max_mission_locals=tmpl.block01.max_mission_locals,
            ped_tail56=ped_tail,
            obj_tail36=obj_tail,
            pools_gap22=gap22,
            radar_tail2=tmpl.de_radar_tail2 or bytes.fromhex(defs["radar_tail2_hex"]),
            gangwars_tail28=bytes.fromhex(defs["gangwars_tail28_hex"]),
            simple_prefs_15=tmpl.block00.de_prefs_raw or bytes.fromhex(defs["simple_prefs_15_hex"]),
            post_effects_default=tmpl.post_effects_raw or bytes.fromhex(defs["post_effects_default_hex"]),
            known_rev_kind=known,
            symbol_table=sym,
        )

    rev_key = str(de_revision)
    if rev_key not in m.get("de_scm_headers", {}):
        raise ConversionError(
            f"Unsupported built-in DE revision {de_revision} (supported: 41, 33). "
            "Pass --de-template <any_de_save.sav> from your target game build for other revisions."
        )
    hdr = m["de_scm_headers"][rev_key]
    try:
        meta_raw = load_bundled_de_metadata(de_revision)
    except DeContainerError as exc:
        raise ConversionError(str(exc)) from exc

    return _DeTargetProfile(
        revision=hdr["revision"],
        version_id=hdr["version_id"],
        seal_variant=hdr["seal_variant"],
        has_searchlights=hdr["has_searchlights"],
        searchlights_raw=b"\x00",
        metadata_raw=meta_raw,
        var_space_size=hdr["var_space_size"],
        script_space_header=bytes.fromhex(hdr["script_space_header_hex"]),
        on_mission_flag_offset=hdr["on_mission_flag_offset"],
        main_script_size=hdr["main_script_size"],
        largest_mission_size=hdr["largest_mission_size"],
        mission_count=hdr["mission_count"],
        exclusive_mission_count=hdr["exclusive_mission_count"],
        max_mission_locals=hdr["max_mission_locals"],
        ped_tail56=bytes.fromhex(defs["ped_tail56_hex"]),
        obj_tail36=bytes.fromhex(defs["obj_tail36_hex"]),
        pools_gap22=bytes.fromhex(defs["pools_gap22_hex"]),
        radar_tail2=bytes.fromhex(defs["radar_tail2_hex"]),
        gangwars_tail28=bytes.fromhex(defs["gangwars_tail28_hex"]),
        simple_prefs_15=bytes.fromhex(defs["simple_prefs_15_hex"]),
        post_effects_default=bytes.fromhex(defs["post_effects_default_hex"]),
        known_rev_kind="41" if de_revision == DE_REVISION_41 else "33",
    )


def _apply_segments_forward(src: bytes, dst: bytearray, segments: list[list[int]]) -> None:
    for src_start, src_end, delta in segments:
        dst_start = src_start + delta
        length = src_end - src_start + 4
        if src_start + length <= len(src) and dst_start + length <= len(dst):
            dst[dst_start : dst_start + length] = src[src_start : src_start + length]


def _apply_segments_reverse(src: bytes, dst: bytearray, segments: list[list[int]]) -> None:
    for dst_start, dst_end, delta in segments:
        src_start = dst_start + delta
        length = dst_end - dst_start + 4
        if src_start + length <= len(src) and dst_start + length <= len(dst):
            dst[dst_start : dst_start + length] = src[src_start : src_start + length]


def _check_de_normal_save(save: SavedSaveFile, target_label: str) -> None:
    if (
        save.block02.is_mission_save
        or save.block02.de_is_autosave_pool
        or save.block01.is_odd_job == 1
        or any(t.is_mission for t in save.block01.threads)
    ):
        raise ConversionError(
            f"This Definitive Edition save is an autosave / mid-mission / odd-job save "
            f"(save_state_type={save.block01.save_game_state_type}, e.g. GTASAsf9.sav). "
            f"Converting to {target_label} requires a normal safehouse save (slots 1-8) outside of missions."
        )


def _de_script_space_to_android(save: SavedSaveFile, game_time_ms: int, m: dict) -> bytes:
    mob_hdr = m["scm_headers"]["android"]
    de_space = save.block01.script_space
    vs = len(de_space)
    out = bytearray(mob_hdr["var_space_size"])
    out[:8] = bytes.fromhex(mob_hdr["script_space_header_hex"])

    if vs == DE_VAR_SPACE_SIZE_R41 and save.block01.main_script_size == DE_MAIN_SIZE_R41:
        _apply_segments_reverse(de_space, out, m["global_mob_to_de41_segments"])
    elif vs == DE_VAR_SPACE_SIZE_R33 and save.block01.main_script_size == DE_MAIN_SIZE_R33:
        _apply_segments_reverse(de_space, out, m["global_mob_to_de33_segments"])
    else:
        # Dynamic symbol-driven projection: arbitrary DE revision -> rev 41 -> Classic Android
        src_sym = _parse_save_symbol_table(save)
        r41_sym = load_bundled_de_symbol_table(DE_REVISION_41, DE_VAR_SPACE_SIZE_R41, DE_MAIN_SIZE_R41)
        segs_to_r41 = build_symbol_global_segments(src_sym, r41_sym)
        r41_buf = bytearray(DE_VAR_SPACE_SIZE_R41)
        _apply_segments_forward(de_space, r41_buf, segs_to_r41)
        _apply_segments_reverse(bytes(r41_buf), out, m["global_mob_to_de41_segments"])

    # Restore Classic Android ms_skip startup strings (reverting DE's 12 updated strings) & timer
    for off, val in m["mobile_startup_globals"]:
        struct.pack_into("<i", out, off, val)
    struct.pack_into("<I", out, m["mobile_gametime_global_offset"], game_time_ms & 0xFFFFFFFF)
    return bytes(out)


def _android_script_space_to_de(
    mob_space: bytes,
    game_time_ms: int,
    profile: _DeTargetProfile,
    m: dict,
) -> bytes:
    if len(mob_space) != m["scm_headers"]["android"]["var_space_size"]:
        raise ConversionError(
            f"Non-standard Android ScriptSpace size {len(mob_space)} bytes (expected 49212). "
            "Saves created with modified mainV1.scm scripts are not supported."
        )

    if profile.known_rev_kind == "41":
        out = bytearray(profile.var_space_size)
        out[:8] = profile.script_space_header
        _apply_segments_forward(mob_space, out, m["global_mob_to_de41_segments"])
        for off, val in m["de41_ms_skip_overrides"]:
            struct.pack_into("<i", out, off, val)
        struct.pack_into("<I", out, m["de_scm_headers"]["41"]["gametime_global_offset"], game_time_ms & 0xFFFFFFFF)
        return bytes(out)

    if profile.known_rev_kind == "33":
        out = bytearray(profile.var_space_size)
        out[:8] = profile.script_space_header
        _apply_segments_forward(mob_space, out, m["global_mob_to_de33_segments"])
        for off, val in m["de33_ms_skip_overrides"]:
            struct.pack_into("<i", out, off, val)
        struct.pack_into("<I", out, m["de_scm_headers"]["33"]["gametime_global_offset"], game_time_ms & 0xFFFFFFFF)
        return bytes(out)

    # Custom DE revision via --de-template: project Android -> DE41 -> custom template via METADATA symbols
    r41_buf = bytearray(DE_VAR_SPACE_SIZE_R41)
    r41_buf[:8] = bytes.fromhex(m["de_scm_headers"]["41"]["script_space_header_hex"])
    _apply_segments_forward(mob_space, r41_buf, m["global_mob_to_de41_segments"])
    for off, val in m["de41_ms_skip_overrides"]:
        struct.pack_into("<i", r41_buf, off, val)
    struct.pack_into("<I", r41_buf, m["de_scm_headers"]["41"]["gametime_global_offset"], game_time_ms & 0xFFFFFFFF)

    r41_sym = load_bundled_de_symbol_table(DE_REVISION_41, DE_VAR_SPACE_SIZE_R41, DE_MAIN_SIZE_R41)
    assert profile.symbol_table is not None
    segs_r41_to_custom = build_symbol_global_segments(r41_sym, profile.symbol_table)
    out = bytearray(profile.var_space_size)
    out[:8] = profile.script_space_header
    _apply_segments_forward(bytes(r41_buf), out, segs_r41_to_custom)
    # Set DEBUG_GAME_TIMER if present in custom symbol table
    gt_entry = profile.symbol_table.globals_by_key.get(("MS_SKIP", "DEBUG_GAME_TIMER"))
    if gt_entry is not None:
        struct.pack_into("<I", out, gt_entry[0], game_time_ms & 0xFFFFFFFF)
    return bytes(out)


def convert_de_to_android(
    save: SavedSaveFile,
    android_layout: AndroidLayout = "2.10",
) -> ConversionResult:
    """Convert a parsed GTA:SA Definitive Edition save (.sav/.slot/Switch) to Classic Android (.b)."""
    if save.platform != "de":
        raise ConversionError("Input save is not a Definitive Edition save file.")
    _check_de_normal_save(save, "Classic Android")

    m = load_mappings()
    warnings: list[str] = []
    game_time_ms = save.block00.game_time_ms

    # --- Block 0: SimpleVars ---
    gxt_key = (save.block00.save_name or save.last_mission_key or "ITBEG").strip().upper()
    b0 = Block00SimpleVars(
        version_id=ANDROID_VERSION_ID_V4,
        save_name=gxt_key,
        raw_save_name=_encode_android_utf16_name(gxt_key),
        common_middle=save.block00.common_middle,
        ciney_cam_help=save.block00.ciney_cam_help,
        waypoint_blip=save.block00.waypoint_blip,
        quit_enter_car_help=save.block00.quit_enter_car_help,
        taxi_nitro_cheat=save.block00.taxi_nitro_cheat,
        pimp_cheat=save.block00.pimp_cheat,
        android_prefs_raw=None,
        cp_index=save.block00.cp_index,
    )

    # --- Block 1: CTheScripts ---
    mob_hdr = m["scm_headers"]["android"]
    mob_space = _de_script_space_to_android(save, game_time_ms, m)
    mob_fixed_mid = save.block01.with_on_mission_flag_offset(mob_hdr["on_mission_flag_offset"])

    mob_idle = m["mob_thread_idle_ip"]
    vs = save.block01.var_space_size
    msz = save.block01.main_script_size
    custom_anchors_to_r41: list[list[int]] | None = None
    if vs == DE_VAR_SPACE_SIZE_R41 and msz == DE_MAIN_SIZE_R41:
        ip_de_to_mob = {de_ip: mob_ip for mob_ip, de_ip in m["ip_mob_to_de41_pairs"]}
    elif vs == DE_VAR_SPACE_SIZE_R33 and msz == DE_MAIN_SIZE_R33:
        ip_de_to_mob = {de_ip: mob_ip for mob_ip, de_ip in m["ip_mob_to_de33_pairs"]}
    else:
        src_sym = _parse_save_symbol_table(save)
        r41_sym = load_bundled_de_symbol_table(DE_REVISION_41, DE_VAR_SPACE_SIZE_R41, DE_MAIN_SIZE_R41)
        custom_anchors_to_r41 = build_symbol_label_anchors(src_sym, r41_sym)
        ip_de_to_mob = {de_ip: mob_ip for mob_ip, de_ip in m["ip_mob_to_de41_pairs"]}

    def _lookup_de_ip(ip: int) -> int | None:
        if custom_anchors_to_r41 is not None:
            ip = map_ip_via_anchors(custom_anchors_to_r41, ip)
        return ip_de_to_mob.get(ip)

    mob_threads: list[ScriptThread] = []
    ip_exact_count = 0
    ip_fallback_count = 0
    dropped_threads = 0

    for thr in save.block01.threads:
        if thr.is_external:
            dropped_threads += 1
            warnings.append(
                f"Dropped active DE streamed script thread {thr.name!r} (streamed bytecode differs from Classic Android)."
            )
            continue

        tname_l = thr.name.lower()
        mapped_ip = _lookup_de_ip(thr.relative_ip)
        new_stack_depth = thr.stack_depth
        new_rel_ret = [0] * 8

        if mapped_ip is not None:
            ip_exact_count += 1
            for si in range(min(thr.stack_depth, 8)):
                ret_ip = thr.relative_return_stack[si]
                if ret_ip == 0:
                    continue
                m_ret = _lookup_de_ip(ret_ip)
                if m_ret is None:
                    if tname_l in mob_idle:
                        warnings.append(
                            f"Thread {thr.name!r} return address 0x{ret_ip:x} had no exact Classic Android match; "
                            f"reset thread to idle loop 0x{mob_idle[tname_l]:x}."
                        )
                        mapped_ip = mob_idle[tname_l]
                        new_stack_depth = 0
                        new_rel_ret = [0] * 8
                        ip_fallback_count += 1
                        break
                    raise ConversionError(f"Unmapped DE return IP 0x{ret_ip:x} in thread {thr.name!r}.")
                new_rel_ret[si] = m_ret
        else:
            if tname_l in mob_idle:
                mapped_ip = mob_idle[tname_l]
                new_stack_depth = 0
                ip_fallback_count += 1
                warnings.append(
                    f"Thread {thr.name!r} DE IP 0x{thr.relative_ip:x} had no exact Classic Android match; "
                    f"reset to idle loop 0x{mapped_ip:x}."
                )
            else:
                raise ConversionError(
                    f"Unrecognized DE thread {thr.name!r} at IP 0x{thr.relative_ip:x} "
                    "(not present in vanilla GTA:SA)."
                )

        mob_threads.append(
            ScriptThread(
                handle=thr.handle,
                streamed_script_index=-1,
                p_next=0,
                p_prev=0,
                name=thr.name,
                raw_name=thr.raw_name,
                base_ip=0,
                current_ip=0,
                return_stack=[0] * 8,
                stack_depth=new_stack_depth,
                locals=list(thr.locals[:40]),
                timers=list(thr.timers),
                flags_tail=thr.flags_tail,
                relative_ip=mapped_ip,
                relative_return_stack=new_rel_ret,
            )
        )

    b1 = Block01Scripts(
        var_space_size=mob_hdr["var_space_size"],
        script_space=mob_space,
        fixed_middle=mob_fixed_mid,
        main_script_size=mob_hdr["main_script_size"],
        largest_mission_size=mob_hdr["largest_mission_size"],
        mission_count=mob_hdr["mission_count"],
        exclusive_mission_count=mob_hdr["exclusive_mission_count"],
        max_mission_locals=mob_hdr["max_mission_locals"],
        threads=mob_threads,
        save_game_state_type=6,  # eNormalSave
        resource_manager_raw=b"\x00\x00",
        is_odd_job=0,
    )

    # --- Block 2: CPools ---
    player_handle = save.block02.peds[0].handle if save.block02.peds else 1
    mob_peds = [copy.deepcopy(p) for p in save.block02.peds]
    for p in mob_peds:
        p.de_tail_56 = None
        p.de_extra_byte = 0
    if save.block02.vehicle_count > 0:
        warnings.append(
            f"Omitted {save.block02.vehicle_count} loose street vehicle(s) from DE POOLS "
            "(all stored safehouse garage vehicles in GARAGES are fully preserved)."
        )
    mob_objs = [copy.deepcopy(o) for o in save.block02.objects]
    for o in mob_objs:
        o.de_tail_36 = None
        o.de_extra_byte = 0

    b2 = Block02Pools(
        peds=mob_peds,
        objects=mob_objs,
        vehicle_count=0,
        vehicles_raw=b"",
        vehicle_tail_handles=(-1, 3, player_handle, -1),
        is_mission_save=False,
    )

    # --- Remaining blocks ---
    raw_blocks = {k: v for k, v in save.raw_blocks.items()}
    raw_blocks[9] = b"".join(save.radar_blips[:ANDROID_RADAR_BLIPS_V4])
    post_effects = save.post_effects_raw or bytes.fromhex(m["post_effects_default_hex"])
    if save.de_briefs and len(save.de_briefs) == 20:
        briefs = [(s1, nums) for s1, _s2, nums in save.de_briefs]
    else:
        briefs = [(b"", (-1, -1, -1, -1, -1, -1))] * 20

    out_save = SavedSaveFile(
        platform="android",
        pc_version=None,
        android_layout=android_layout,
        android_format_version=4,
        file_size=0,
        checksum_stored=0,
        checksum_computed=0,
        block00=b0,
        block01=b1,
        block02=b2,
        raw_blocks=raw_blocks,
        radar_blips=list(save.radar_blips[:ANDROID_RADAR_BLIPS_V4]),
        gang_wars_base=save.gang_wars_base,
        gang_wars_mobile_ext=save.gang_wars_mobile_ext,
        post_effects_raw=post_effects,
        briefs=briefs,
    )
    raw_bytes = serialize_save_bytes(out_save)
    csum = compute_checksum(raw_bytes)
    out_save.file_size = len(raw_bytes)
    out_save.checksum_stored = csum
    out_save.checksum_computed = csum

    return ConversionResult(
        save=out_save,
        raw_bytes=raw_bytes,
        source_platform="de",
        target_platform="android",
        warnings=warnings,
        stats={
            "source_de_revision": save.de_revision or 0,
            "target_android_layout": android_layout,
            "threads_converted": len(mob_threads),
            "threads_dropped": dropped_threads,
            "ips_exact": ip_exact_count,
            "ips_fallback": ip_fallback_count,
            "objects_converted": len(mob_objs),
            "output_bytes": len(raw_bytes),
        },
    )


def convert_de_to_pc(
    save: SavedSaveFile,
    pc_version: PcVersion = "1.0",
    save_timestamp: datetime.datetime | None = None,
) -> ConversionResult:
    """Convert a parsed GTA:SA Definitive Edition save (.sav/.slot/Switch) to Classic PC (.b)."""
    if save.platform != "de":
        raise ConversionError("Input save is not a Definitive Edition save file.")
    _check_de_normal_save(save, "Classic PC")

    if save_timestamp is None and save.block00.de_timestamp_ticks > 0:
        save_timestamp = fdatetime_to_datetime(save.block00.de_timestamp_ticks).replace(tzinfo=None)

    step1 = convert_de_to_android(save, android_layout="2.10")
    step2 = convert_android_to_pc(step1.save, pc_version=pc_version, save_timestamp=save_timestamp)
    return ConversionResult(
        save=step2.save,
        raw_bytes=step2.raw_bytes,
        source_platform="de",
        target_platform="pc",
        warnings=step1.warnings + step2.warnings,
        stats={
            "source_de_revision": save.de_revision or 0,
            "target_pc_version": pc_version,
            "threads_converted": step2.stats["threads_converted"],
            "threads_dropped": int(step1.stats["threads_dropped"]) + int(step2.stats["threads_dropped"]),
            "ips_exact": step2.stats["ips_exact"],
            "ips_fallback": int(step1.stats["ips_fallback"]) + int(step2.stats["ips_fallback"]),
            "objects_converted": step2.stats["objects_converted"],
            "output_bytes": len(step2.raw_bytes),
        },
    )


def convert_android_to_de(
    save: SavedSaveFile,
    de_revision: int = DE_REVISION_41,
    de_template: str | Path | SavedSaveFile | None = None,
    save_timestamp: datetime.datetime | None = None,
    add_ms_skip: bool = True,
) -> ConversionResult:
    """Convert a parsed Classic Android save (.b) to GTA:SA Definitive Edition (.sav/.slot/Switch)."""
    if save.platform != "android":
        raise ConversionError("Input save is not a Classic Android save file.")
    if save.block02.is_mission_save or save.block01.is_odd_job == 1 or any(t.is_mission for t in save.block01.threads):
        raise ConversionError(
            "This Android save is a mid-mission / checkpoint / autosave. "
            "Please save at a safehouse (slots 1-8) outside of missions before converting to Definitive Edition."
        )

    m = load_mappings()
    profile = _resolve_de_target_profile(de_revision, de_template, m)
    warnings: list[str] = []
    game_time_ms = save.block00.game_time_ms

    # --- SIMPLE_VARIABLES ---
    gxt_key = (save.block00.save_name or save.last_mission_key or "ITBEG").strip().upper()
    raw_key = gxt_key.encode("ascii", errors="ignore")[:62] or b"ITBEG"
    raw_key += b"\x00"
    ts_ticks = datetime_to_fdatetime(save_timestamp)

    b0 = Block00SimpleVars(
        version_id=profile.version_id,
        save_name=gxt_key,
        raw_save_name=raw_key,
        common_middle=save.block00.common_middle,
        ciney_cam_help=save.block00.ciney_cam_help,
        waypoint_blip=save.block00.waypoint_blip,
        quit_enter_car_help=save.block00.quit_enter_car_help,
        taxi_nitro_cheat=save.block00.taxi_nitro_cheat,
        pimp_cheat=save.block00.pimp_cheat,
        cp_index=save.block00.cp_index,
        de_prefs_raw=profile.simple_prefs_15,
        de_extra_cam_byte=0x02,
        de_mid_zero_block=b"\x00" * 23,
        de_timestamp_ticks=ts_ticks,
    )

    # --- SCRIPTS ---
    de_space = _android_script_space_to_de(save.block01.script_space, game_time_ms, profile, m)
    de_fixed_mid = save.block01.with_on_mission_flag_offset(profile.on_mission_flag_offset)

    custom_anchors_from_r41: list[list[int]] | None = None
    if profile.known_rev_kind == "41":
        ip_mob_to_de = {mob_ip: de_ip for mob_ip, de_ip in m["ip_mob_to_de41_pairs"]}
        de_idle = m["de41_thread_idle_ip"]
        ms_skip_idle = m["de_scm_headers"]["41"]["ms_skip_idle_ip"]
    elif profile.known_rev_kind == "33":
        ip_mob_to_de = {mob_ip: de_ip for mob_ip, de_ip in m["ip_mob_to_de33_pairs"]}
        de_idle = m["de33_thread_idle_ip"]
        ms_skip_idle = m["de_scm_headers"]["33"]["ms_skip_idle_ip"]
    else:
        assert profile.symbol_table is not None
        r41_sym = load_bundled_de_symbol_table(DE_REVISION_41, DE_VAR_SPACE_SIZE_R41, DE_MAIN_SIZE_R41)
        custom_anchors_from_r41 = build_symbol_label_anchors(r41_sym, profile.symbol_table)
        ip_mob_to_de = {
            mob_ip: map_ip_via_anchors(custom_anchors_from_r41, de_ip)
            for mob_ip, de_ip in m["ip_mob_to_de41_pairs"]
        }
        de_idle = {
            nm: map_ip_via_anchors(custom_anchors_from_r41, dip)
            for nm, dip in m["de41_thread_idle_ip"].items()
        }
        ms_skip_idle = map_ip_via_anchors(custom_anchors_from_r41, m["de_scm_headers"]["41"]["ms_skip_idle_ip"])

    de_threads: list[ScriptThread] = []
    used_handles: set[int] = set()
    ip_exact_count = 0
    ip_fallback_count = 0
    dropped_threads = 0

    for thr in save.block01.threads:
        if thr.is_external:
            dropped_threads += 1
            warnings.append(
                f"Dropped Classic Android streamed script thread {thr.name!r} (streamed bytecode differs in DE)."
            )
            continue

        tname_l = thr.name.lower()
        mapped_ip = ip_mob_to_de.get(thr.relative_ip)
        new_stack_depth = thr.stack_depth
        new_rel_ret = [0] * 8

        if mapped_ip is not None:
            ip_exact_count += 1
            for si in range(min(thr.stack_depth, 8)):
                ret_ip = thr.relative_return_stack[si]
                if ret_ip == 0:
                    continue
                m_ret = ip_mob_to_de.get(ret_ip)
                if m_ret is None:
                    if tname_l in de_idle:
                        warnings.append(
                            f"Thread {thr.name!r} return address 0x{ret_ip:x} had no exact DE match; "
                            f"reset thread to DE idle loop 0x{de_idle[tname_l]:x}."
                        )
                        mapped_ip = de_idle[tname_l]
                        new_stack_depth = 0
                        new_rel_ret = [0] * 8
                        ip_fallback_count += 1
                        break
                    raise ConversionError(f"Unmapped return IP 0x{ret_ip:x} in thread {thr.name!r}.")
                new_rel_ret[si] = m_ret
        else:
            if tname_l in de_idle:
                mapped_ip = de_idle[tname_l]
                new_stack_depth = 0
                ip_fallback_count += 1
                warnings.append(
                    f"Thread {thr.name!r} IP 0x{thr.relative_ip:x} had no exact DE match; "
                    f"reset to DE idle loop 0x{mapped_ip:x}."
                )
            else:
                raise ConversionError(
                    f"Unrecognized thread {thr.name!r} at IP 0x{thr.relative_ip:x} (not present in vanilla GTA:SA)."
                )

        used_handles.add(thr.handle & 0x7FFF)
        de_threads.append(
            ScriptThread(
                handle=thr.handle,
                streamed_script_index=-1,
                p_next=0,
                p_prev=0,
                name=thr.name,
                raw_name=thr.raw_name,
                base_ip=0,
                current_ip=0,
                return_stack=[0] * 8,
                stack_depth=new_stack_depth,
                locals=list((thr.locals + [0] * 40)[:40]),
                timers=list(thr.timers),
                flags_tail=thr.flags_tail,
                relative_ip=mapped_ip,
                relative_return_stack=new_rel_ret,
            )
        )

    if add_ms_skip and not any(t.name.lower() == "ms_skip" for t in de_threads):
        free_handle = next((h for h in range(95, -1, -1) if h not in used_handles), 94)
        de_threads.append(_make_idle_ms_skip_thread(free_handle, game_time_ms, m, idle_ip=ms_skip_idle))

    b1 = Block01Scripts(
        var_space_size=profile.var_space_size,
        script_space=de_space,
        fixed_middle=de_fixed_mid,
        main_script_size=profile.main_script_size,
        largest_mission_size=profile.largest_mission_size,
        mission_count=profile.mission_count,
        exclusive_mission_count=profile.exclusive_mission_count,
        max_mission_locals=profile.max_mission_locals,
        threads=de_threads,
        save_game_state_type=2,  # Standard DE manual save
        resource_manager_raw=b"\x00\x00",
        is_odd_job=0,
    )

    # --- POOLS ---
    player_handle = save.block02.peds[0].handle if save.block02.peds else 1
    de_peds = [copy.deepcopy(p) for p in save.block02.peds]
    for p in de_peds:
        p.de_tail_56 = profile.ped_tail56
        p.de_extra_byte = 0
    if save.block02.vehicle_count > 0:
        warnings.append(
            f"Omitted {save.block02.vehicle_count} loose street vehicle(s) from Classic Android POOLS "
            "(all stored safehouse garage vehicles in Block 3 are fully preserved)."
        )
    de_objs = [copy.deepcopy(o) for o in save.block02.objects]
    for o in de_objs:
        o.de_tail_36 = profile.obj_tail36
        o.de_extra_byte = 0
        o.de_pad_28_29 = b"\x00\x00"

    b2 = Block02Pools(
        peds=de_peds,
        objects=de_objs,
        vehicle_count=0,
        vehicles_raw=b"",
        vehicle_tail_handles=(-1, 3, player_handle, -1),
        is_mission_save=False,
        de_pools_gap22=profile.pools_gap22,
        de_is_autosave_pool=False,
    )

    # --- RADAR / STATS / GANGWARS / POSTEFFECTS / BRIEFS / SEARCHLIGHTS ---
    de_blips = list(save.radar_blips[:ANDROID_RADAR_BLIPS_V4])
    while len(de_blips) < ANDROID_RADAR_BLIPS_V4:
        de_blips.append(b"\x00" * RADAR_BLIP_SIZE)

    raw_blocks = {k: v for k, v in save.raw_blocks.items()}
    raw_blocks[9] = b"".join(de_blips)

    de_briefs: list[tuple[bytes, bytes, tuple[int, ...]]]
    if save.briefs and len(save.briefs) == 20:
        de_briefs = [(lbl, b"", nums) for lbl, nums in save.briefs]
    else:
        de_briefs = [(b"", b"", (-1, -1, -1, -1, -1, -1))] * 20

    out_save = SavedSaveFile(
        platform="de",
        pc_version=None,
        android_layout=None,
        android_format_version=None,
        file_size=0,
        checksum_stored=0,
        checksum_computed=0,
        block00=b0,
        block01=b1,
        block02=b2,
        raw_blocks=raw_blocks,
        radar_blips=de_blips,
        gang_wars_base=save.gang_wars_base,
        gang_wars_mobile_ext=save.gang_wars_mobile_ext,
        post_effects_raw=profile.post_effects_default,
        briefs=[(s1, nums) for s1, _s2, nums in de_briefs],
        de_revision=profile.revision,
        de_seal_variant=profile.seal_variant,
        de_metadata_raw=profile.metadata_raw,
        de_radar_tail2=profile.radar_tail2,
        de_stats_extra_stat=0,
        de_stats_tail4=b"\x00\x00\x00\x00",
        de_gangwars_tail28=profile.gangwars_tail28,
        de_briefs=de_briefs,
        de_has_searchlights=profile.has_searchlights,
        de_searchlights_raw=profile.searchlights_raw,
    )
    raw_bytes = serialize_save_bytes(out_save)
    out_save.file_size = len(raw_bytes)
    out_save.de_seal_stored = raw_bytes[8:24]
    out_save.de_seal_valid = detect_de_seal(raw_bytes) is not None

    return ConversionResult(
        save=out_save,
        raw_bytes=raw_bytes,
        source_platform="android",
        target_platform="de",
        warnings=warnings,
        stats={
            "source_android_layout": save.android_layout or "2.10",
            "target_de_revision": profile.revision,
            "target_de_seal": profile.seal_variant,
            "threads_converted": len(de_threads),
            "threads_dropped": dropped_threads,
            "ips_exact": ip_exact_count,
            "ips_fallback": ip_fallback_count,
            "objects_converted": len(de_objs),
            "output_bytes": len(raw_bytes),
        },
    )


def convert_pc_to_de(
    save: SavedSaveFile,
    de_revision: int = DE_REVISION_41,
    de_template: str | Path | SavedSaveFile | None = None,
    save_timestamp: datetime.datetime | None = None,
    add_ms_skip: bool = True,
) -> ConversionResult:
    """Convert a parsed Classic PC (v1.0 or v2.0) save (.b) to GTA:SA Definitive Edition (.sav/.slot/Switch)."""
    if save.platform != "pc":
        raise ConversionError("Input save is not a Classic PC save file.")
    if save_timestamp is None:
        st = save.block00.system_time
        try:
            save_timestamp = datetime.datetime(
                st.year, st.month, st.day, st.hour, st.minute, st.second,
                min(st.milliseconds * 1000, 999_999),
                tzinfo=datetime.timezone.utc,
            )
        except ValueError:
            save_timestamp = datetime.datetime.now(datetime.timezone.utc)

    step1 = convert_pc_to_android(save, android_layout="2.10", add_ms_skip=add_ms_skip)
    step2 = convert_android_to_de(
        step1.save,
        de_revision=de_revision,
        de_template=de_template,
        save_timestamp=save_timestamp,
        add_ms_skip=add_ms_skip,
    )
    return ConversionResult(
        save=step2.save,
        raw_bytes=step2.raw_bytes,
        source_platform="pc",
        target_platform="de",
        warnings=step1.warnings + step2.warnings,
        stats={
            "source_pc_version": save.pc_version or "1.0",
            "target_de_revision": step2.stats["target_de_revision"],
            "target_de_seal": step2.stats["target_de_seal"],
            "threads_converted": step2.stats["threads_converted"],
            "ips_exact": step2.stats["ips_exact"],
            "ips_fallback": int(step1.stats["ips_fallback"]) + int(step2.stats["ips_fallback"]),
            "objects_converted": step2.stats["objects_converted"],
            "output_bytes": len(step2.raw_bytes),
        },
    )


def convert_de_revision(
    save: SavedSaveFile,
    target_revision: int = DE_REVISION_41,
    de_template: str | Path | SavedSaveFile | None = None,
    save_timestamp: datetime.datetime | None = None,
) -> ConversionResult:
    """Convert between GTA:SA Definitive Edition revisions (e.g. rev 33 <-> rev 41) or re-seal/adapt via template."""
    if save.platform != "de":
        raise ConversionError("Input save is not a Definitive Edition save file.")
    m = load_mappings()
    src_rev = save.de_revision if save.de_revision is not None else DE_REVISION_41
    profile = _resolve_de_target_profile(target_revision, de_template, m)
    warnings: list[str] = []

    # Fast lossless path when source and target share the exact same revision & SCM layout (re-seal / platform repack)
    if (
        src_rev == profile.revision
        and save.block01.var_space_size == profile.var_space_size
        and save.block01.main_script_size == profile.main_script_size
        and (de_template is None or save.de_metadata_raw == profile.metadata_raw)
    ):
        out = copy.deepcopy(save)
        out.de_seal_variant = profile.seal_variant
        if save_timestamp is not None:
            out.block00.de_timestamp_ticks = datetime_to_fdatetime(save_timestamp)
        raw_bytes = serialize_save_bytes(out)
        out.file_size = len(raw_bytes)
        out.de_seal_stored = raw_bytes[8:24]
        out.de_seal_valid = detect_de_seal(raw_bytes) is not None
        return ConversionResult(
            save=out,
            raw_bytes=raw_bytes,
            source_platform="de",
            target_platform="de",
            warnings=warnings,
            stats={
                "source_de_revision": src_rev,
                "target_de_revision": profile.revision,
                "target_de_seal": profile.seal_variant,
                "mode": "reseal_exact",
                "output_bytes": len(raw_bytes),
            },
        )

    # Cross-revision DE conversion using exact METADATA symbols (globals + MAIN //Labels)!
    if save.block02.de_is_autosave_pool and ((src_rev >= DE_REVISION_41) != (profile.revision >= DE_REVISION_41)):
        raise ConversionError(
            f"Cannot cross-convert DE autosave pool between rev {src_rev} and rev {profile.revision} "
            "(entity binary structure differs inside autosave pool payload). Use a manual safehouse save (slots 1-8)."
        )

    src_sym = _parse_save_symbol_table(save)
    dst_sym = (
        profile.symbol_table
        if profile.symbol_table is not None
        else load_bundled_de_symbol_table(profile.revision, profile.var_space_size, profile.main_script_size)
    )
    glob_segs = build_symbol_global_segments(src_sym, dst_sym)
    lbl_anchors = build_symbol_label_anchors(src_sym, dst_sym)

    out = copy.deepcopy(save)
    out.de_revision = profile.revision
    out.de_seal_variant = profile.seal_variant
    out.de_metadata_raw = profile.metadata_raw
    out.de_has_searchlights = profile.has_searchlights
    out.de_searchlights_raw = profile.searchlights_raw
    out.block00.version_id = profile.version_id
    if save_timestamp is not None:
        out.block00.de_timestamp_ticks = datetime_to_fdatetime(save_timestamp)

    # Remap ScriptSpace via exact symbol segments
    new_space = bytearray(profile.var_space_size)
    new_space[:8] = profile.script_space_header
    _apply_segments_forward(save.block01.script_space, new_space, glob_segs)
    out.block01.var_space_size = profile.var_space_size
    out.block01.script_space = bytes(new_space)
    out.block01.fixed_middle = save.block01.with_on_mission_flag_offset(profile.on_mission_flag_offset)
    out.block01.main_script_size = profile.main_script_size
    out.block01.largest_mission_size = profile.largest_mission_size
    out.block01.mission_count = profile.mission_count
    out.block01.exclusive_mission_count = profile.exclusive_mission_count
    out.block01.max_mission_locals = profile.max_mission_locals

    # Remap all MAIN thread IPs & return stacks via exact //Labels anchors
    kept_threads: list[ScriptThread] = []
    for thr in out.block01.threads:
        if thr.is_external:
            warnings.append(f"Dropped DE streamed script thread {thr.name!r} during cross-revision conversion.")
            continue
        thr.relative_ip = map_ip_via_anchors(lbl_anchors, thr.relative_ip)
        for i in range(min(thr.stack_depth, 8)):
            if thr.relative_return_stack[i]:
                thr.relative_return_stack[i] = map_ip_via_anchors(lbl_anchors, thr.relative_return_stack[i])
        kept_threads.append(thr)
    out.block01.threads = kept_threads

    # If entity trailing byte presence changes (rev 33 <-> rev 41) and loose vehicles exist, clear loose vehicles
    if (src_rev >= DE_REVISION_41) != (profile.revision >= DE_REVISION_41) and out.block02.vehicle_count > 0:
        warnings.append(
            f"Omitted {out.block02.vehicle_count} loose street vehicle(s) during rev {src_rev} -> rev {profile.revision} "
            "conversion (all safehouse garage vehicles in GARAGES are fully preserved)."
        )
        out.block02.vehicle_count = 0
        out.block02.vehicles_raw = b""
        for p in out.block02.peds:
            p.de_extra_byte = 0
        for o in out.block02.objects:
            o.de_extra_byte = 0

    raw_bytes = serialize_save_bytes(out)
    out.file_size = len(raw_bytes)
    out.de_seal_stored = raw_bytes[8:24]
    out.de_seal_valid = detect_de_seal(raw_bytes) is not None

    return ConversionResult(
        save=out,
        raw_bytes=raw_bytes,
        source_platform="de",
        target_platform="de",
        warnings=warnings,
        stats={
            "source_de_revision": src_rev,
            "target_de_revision": profile.revision,
            "target_de_seal": profile.seal_variant,
            "mode": "symbol_remap",
            "global_segments_mapped": len(glob_segs),
            "label_anchors": len(lbl_anchors),
            "threads_converted": len(kept_threads),
            "output_bytes": len(raw_bytes),
        },
    )


def convert_save_bytes(
    data: bytes,
    target: Literal["auto", "android", "pc", "de"] = "auto",
    pc_version: PcVersion = "1.0",
    android_layout: AndroidLayout = "2.10",
    de_revision: int = DE_REVISION_41,
    de_template: str | Path | SavedSaveFile | None = None,
    add_ms_skip: bool = True,
    save_timestamp: datetime.datetime | None = None,
) -> ConversionResult:
    """High-level helper: parse raw save bytes and convert to target platform."""
    parsed = parse_save_bytes(data)
    if target == "auto":
        if parsed.platform == "pc":
            target = "android"
        else:
            target = "pc"

    if parsed.platform == "pc" and target == "android":
        return convert_pc_to_android(parsed, android_layout=android_layout, add_ms_skip=add_ms_skip)
    if parsed.platform == "pc" and target == "de":
        return convert_pc_to_de(
            parsed,
            de_revision=de_revision,
            de_template=de_template,
            save_timestamp=save_timestamp,
            add_ms_skip=add_ms_skip,
        )
    if parsed.platform == "pc" and target == "pc":
        return convert_pc_version(parsed, target_pc_version=pc_version)

    if parsed.platform == "android" and target == "pc":
        return convert_android_to_pc(parsed, pc_version=pc_version, save_timestamp=save_timestamp)
    if parsed.platform == "android" and target == "de":
        return convert_android_to_de(
            parsed,
            de_revision=de_revision,
            de_template=de_template,
            save_timestamp=save_timestamp,
            add_ms_skip=add_ms_skip,
        )
    if parsed.platform == "android" and target == "android":
        # Switch v1.08 <-> v2.10 object struct alignment / clean padding
        out = copy.deepcopy(parsed)
        out.android_layout = android_layout
        raw_bytes = serialize_save_bytes(out)
        csum = compute_checksum(raw_bytes)
        out.file_size = len(raw_bytes)
        out.checksum_stored = csum
        out.checksum_computed = csum
        return ConversionResult(
            save=out,
            raw_bytes=raw_bytes,
            source_platform="android",
            target_platform="android",
            stats={
                "source_android_layout": parsed.android_layout or "2.10",
                "target_android_layout": android_layout,
                "output_bytes": len(raw_bytes),
            },
        )

    # Source is Definitive Edition
    if target == "android":
        return convert_de_to_android(parsed, android_layout=android_layout)
    if target == "pc":
        return convert_de_to_pc(parsed, pc_version=pc_version, save_timestamp=save_timestamp)
    return convert_de_revision(
        parsed,
        target_revision=de_revision,
        de_template=de_template,
        save_timestamp=save_timestamp,
    )


def convert_save_file(
    input_path: str | Path,
    output_path: str | Path,
    target: Literal["auto", "android", "pc", "de"] = "auto",
    pc_version: PcVersion = "1.0",
    android_layout: AndroidLayout = "2.10",
    de_revision: int = DE_REVISION_41,
    de_template: str | Path | SavedSaveFile | None = None,
    add_ms_skip: bool = True,
    save_timestamp: datetime.datetime | None = None,
) -> ConversionResult:
    """Convert a GTA:SA save file on disk and write the converted result."""
    in_path = Path(input_path)
    raw = in_path.read_bytes()
    # Only default save_timestamp from file mtime when the source format lacks an embedded wall-clock timestamp (Android)
    if save_timestamp is None and not (len(raw) >= 4 and raw[:4] == b"\x00\xff\x00\xff"):
        parsed_probe = parse_save_bytes(raw)
        if parsed_probe.platform == "android":
            save_timestamp = datetime.datetime.fromtimestamp(in_path.stat().st_mtime)
    res = convert_save_bytes(
        raw,
        target=target,
        pc_version=pc_version,
        android_layout=android_layout,
        de_revision=de_revision,
        de_template=de_template,
        add_ms_skip=add_ms_skip,
        save_timestamp=save_timestamp,
    )
    out_p = Path(output_path)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_bytes(res.raw_bytes)
    return res
