"""Bidirectional GTA: San Andreas save file conversion engine (PC <-> Android)."""
from __future__ import annotations

import copy
import datetime
import functools
import json
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from .constants import (
    ANDROID_RADAR_BLIPS_V4,
    ANDROID_VERSION_ID_V4,
    DEFAULT_PC_V1_VERSION_ID,
    DEFAULT_PC_V2_VERSION_ID,
    PC_RADAR_BLIPS,
    RADAR_BLIP_SIZE,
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


def _make_idle_ms_skip_thread(handle: int, game_time_ms: int, m: dict) -> ScriptThread:
    """Construct an authentic idle Mobile `ms_skip` thread (matching stock Android saves)."""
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
        relative_ip=m["ms_skip_idle_ip"],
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


def convert_save_bytes(
    data: bytes,
    target: Literal["auto", "android", "pc"] = "auto",
    pc_version: PcVersion = "1.0",
    android_layout: AndroidLayout = "2.10",
    add_ms_skip: bool = True,
    save_timestamp: datetime.datetime | None = None,
) -> ConversionResult:
    """High-level helper: parse raw save bytes and convert to target platform."""
    parsed = parse_save_bytes(data)
    if target == "auto":
        target = "android" if parsed.platform == "pc" else "pc"

    if parsed.platform == "pc" and target == "android":
        return convert_pc_to_android(parsed, android_layout=android_layout, add_ms_skip=add_ms_skip)
    if parsed.platform == "android" and target == "pc":
        return convert_android_to_pc(parsed, pc_version=pc_version, save_timestamp=save_timestamp)
    if parsed.platform == "pc" and target == "pc":
        return convert_pc_version(parsed, target_pc_version=pc_version)
    # Android -> Android (e.g., switch v1.08 <-> v2.10 object struct alignment / clean padding)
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


def convert_save_file(
    input_path: str | Path,
    output_path: str | Path,
    target: Literal["auto", "android", "pc"] = "auto",
    pc_version: PcVersion = "1.0",
    android_layout: AndroidLayout = "2.10",
    add_ms_skip: bool = True,
    save_timestamp: datetime.datetime | None = None,
) -> ConversionResult:
    """Convert a GTA:SA save file on disk and write the converted result."""
    in_path = Path(input_path)
    if save_timestamp is None:
        save_timestamp = datetime.datetime.fromtimestamp(in_path.stat().st_mtime)
    res = convert_save_bytes(
        in_path.read_bytes(),
        target=target,
        pc_version=pc_version,
        android_layout=android_layout,
        add_ms_skip=add_ms_skip,
        save_timestamp=save_timestamp,
    )
    out_p = Path(output_path)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_bytes(res.raw_bytes)
    return res
