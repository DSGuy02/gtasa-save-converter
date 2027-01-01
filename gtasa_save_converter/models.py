"""Data models representing a parsed GTA: San Andreas save file (Classic PC, Android, or Definitive Edition)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

Platform = Literal["pc", "android", "de"]
PcVersion = Literal["1.0", "2.0"]
AndroidLayout = Literal["2.10", "1.08"]
SealVariant = Literal["inverted", "plain"]


@dataclass
class SystemTime:
    year: int = 2025
    month: int = 1
    day_of_week: int = 0
    day: int = 1
    hour: int = 12
    minute: int = 0
    second: int = 0
    milliseconds: int = 0


@dataclass
class Block00SimpleVars:
    version_id: int
    save_name: str                    # Decoded title (PC ANSI display title or Android GXT key)
    raw_save_name: bytes              # Raw 100B (PC) or 200B (Android) field
    common_middle: bytes              # 180 bytes: PC +0x68..+0x11B == Android +0xCC..+0x17F (identical!)
    ciney_cam_help: int               # 1 byte
    waypoint_blip: int                # uint32
    quit_enter_car_help: int          # 1 byte
    taxi_nitro_cheat: int             # 1 byte
    pimp_cheat: int                   # 1 byte
    # PC-only
    system_time: SystemTime = field(default_factory=SystemTime)
    # Android-only
    android_prefs_raw: bytes | None = None  # 31 bytes (+385..+415)
    cp_index: int = 0
    # Definitive Edition-only
    de_prefs_raw: bytes | None = None       # 15 bytes (+0x9E..+0xAC)
    de_extra_cam_byte: int = 0x02           # 1 byte (+0x59)
    de_mid_zero_block: bytes | None = None  # 23 bytes (+0x86..+0x9C)
    de_timestamp_ticks: int = 0             # Unreal FDateTime UTC ticks (100ns since 0001-01-01)

    @property
    def current_town(self) -> int:
        import struct
        return struct.unpack_from("<I", self.common_middle, 4)[0]

    @property
    def camera_pos(self) -> tuple[float, float, float]:
        import struct
        return struct.unpack_from("<3f", self.common_middle, 8)

    @property
    def game_clock(self) -> tuple[int, int, int, int, int]:
        # month, day, hour, minute, weekday
        return tuple(self.common_middle[28:33])  # type: ignore[return-value]

    @property
    def has_ever_cheated(self) -> bool:
        return bool(self.common_middle[40])

    @property
    def game_time_ms(self) -> int:
        import struct
        return struct.unpack_from("<I", self.common_middle, 44)[0]

    @property
    def current_interior(self) -> int:
        import struct
        return struct.unpack_from("<i", self.common_middle, 92)[0]


@dataclass
class ScriptThread:
    handle: int                       # uint16 (bit 0x8000 = mission script on Android)
    streamed_script_index: int        # int32 (-1 for main.scm threads; Android only on disk)
    p_next: int                       # uint32 (disposable runtime ptr)
    p_prev: int                       # uint32 (disposable runtime ptr)
    name: str                         # up to 8 chars ASCII
    raw_name: bytes                   # 8 bytes
    base_ip: int                      # uint32
    current_ip: int                   # uint32
    return_stack: list[int]           # 8 uint32s
    stack_depth: int                  # uint16
    locals: list[int]                 # 32 int32s (PC) or 40 int32s (Android)
    timers: list[int]                 # 2 uint32s
    flags_tail: bytes                 # 28 bytes (isActive .. isMission + pad; identical PC & Android)
    relative_ip: int                  # uint32
    relative_return_stack: list[int]  # 8 uint32s
    mission_code: bytes | None = None # 69,000 B (Android mission/checkpoint saves only)
    mission_locals: bytes | None = None  # 4,096 B (Android mission/checkpoint saves only)
    stack_depth_pad: int = 0          # uint16 alignment pad after stack_depth

    @property
    def is_mission(self) -> bool:
        return bool(self.flags_tail[24]) or bool(self.handle & 0x8000)

    @property
    def is_external(self) -> bool:
        return bool(self.flags_tail[3]) or self.streamed_script_index >= 0


@dataclass
class Block01Scripts:
    var_space_size: int
    script_space: bytes               # var_space_size bytes
    fixed_middle: bytes               # 2290 bytes (ScriptsForBrains .. bPlayerHasMetDebbieHarry)
    main_script_size: int
    largest_mission_size: int
    mission_count: int
    exclusive_mission_count: int
    max_mission_locals: int
    threads: list[ScriptThread]
    # Android-only fields
    save_game_state_type: int = 0
    resource_manager_raw: bytes = b"\x00\x00"  # u16 count=0 + entries
    is_odd_job: int = 0
    mission_text: bytes | None = None          # 8 bytes if SaveMissionArea
    mission_replay_setting: int | None = None  # i32 if SaveMissionArea

    @property
    def on_mission_flag_offset(self) -> int:
        import struct
        return struct.unpack_from("<I", self.fixed_middle, 1400)[0]

    def with_on_mission_flag_offset(self, new_offset: int) -> bytes:
        import struct
        buf = bytearray(self.fixed_middle)
        struct.pack_into("<I", buf, 1400, new_offset)
        return bytes(buf)


@dataclass
class SavedPed:
    handle: int
    model_id: int
    ped_type: int
    special_model_name: bytes | None  # 9 bytes if 290 <= model_id <= 299
    pos: tuple[float, float, float]
    heading: float                    # Android only (0.0 on PC)
    health: float
    armor: float
    weapons_raw: bytes                # 364 bytes (13 * 28B CWeapon)
    created_by: int
    current_weapon: int
    area_code: int
    last_entry_exit: int
    melee_combo: int
    melee_flags: int
    ped_and_phys_flags: bytes         # 20 bytes (Android only; zeroed/default)
    # Player extension (only when ped_type == 0)
    player_ext_base: bytes | None = None  # 132 bytes (identical PC & Android & DE)
    wanted_multiplier: float = 1.0        # Android & DE (+132..+135)
    # Definitive Edition-only
    de_tail_56: bytes | None = None       # 56 bytes (+420..+476)
    de_extra_byte: int = 0                # rev >= 41 trailing entity byte


@dataclass
class SavedObject:
    handle: int
    model_id: int
    head_32: bytes                    # +0x00..+0x1F (32B identical: pos, right, forward, pad, msg, amt, endOfLife)
    entity_flags_lo: int              # uint32 (+0x20..+0x23)
    entity_flags_hi: int              # uint32 (Android v2.10+ & DE +0x24..+0x27, 0 on PC/v1.08)
    object_flags: int                 # uint32
    created_by: int                   # uint8
    col_damage_effect: int            # uint8
    stored_col_damage_effect: int     # uint8
    physical_flags: int               # uint8
    streamed_script_brain: int = -1   # int16 (Android & DE; -1 default)
    # Definitive Edition-only
    de_tail_36: bytes | None = None   # 36 bytes (+52..+88)
    de_extra_byte: int = 0            # rev >= 41 trailing entity byte
    de_pad_28_29: bytes = b"\x00\x00" # 2 bytes (+0x28..+0x29 alignment pad in v2.10/DE)


@dataclass
class Block02Pools:
    peds: list[SavedPed]
    objects: list[SavedObject]
    # Android & DE
    vehicle_count: int = 0
    vehicles_raw: bytes = b""
    vehicle_tail_handles: tuple[int, int, int, int] = (-1, 3, 1, -1)
    is_mission_save: bool = False
    mission_pool_data_raw: bytes = b""
    mission_post_objects_raw: bytes = b""
    # Definitive Edition-only
    de_pools_gap22: bytes | None = None
    de_is_autosave_pool: bool = False
    de_autosave_post_gap_raw: bytes = b""


@dataclass
class SavedSaveFile:
    platform: Platform
    pc_version: PcVersion | None              # "1.0" or "2.0" if platform == "pc"
    android_layout: AndroidLayout | None      # "2.10" or "1.08" if platform == "android"
    android_format_version: int | None        # 4 (or 3/2) if platform == "android"
    file_size: int
    checksum_stored: int
    checksum_computed: int
    block00: Block00SimpleVars
    block01: Block01Scripts
    block02: Block02Pools
    # Raw bodies (excluding 5-byte "BLOCK" tag) for blocks 3..27
    # Note: raw_blocks[16] is ALWAYS stored in canonical 1,940-byte Classic STATS layout!
    raw_blocks: dict[int, bytes]              # keys 3..27
    # Block 9 radar blips (list of 40-byte entries)
    radar_blips: list[bytes]
    # Block 23 gang wars
    gang_wars_base: bytes                     # 88 bytes (identical PC, Android & DE)
    gang_wars_mobile_ext: bytes = b"\x00\x00\x00\x00\xff\xff\xff\xff"  # 8 bytes (Android & DE)
    # Block 28 CPostEffects (Android & DE, 348 bytes)
    post_effects_raw: bytes | None = None
    # SaveBriefs (Android only, list of 20 (label_bytes, 6 ints))
    briefs: list[tuple[bytes, tuple[int, ...]]] | None = None
    # Definitive Edition-only metadata & extensions
    de_revision: int | None = None
    de_seal_variant: SealVariant | None = None
    de_seal_stored: bytes | None = None
    de_seal_valid: bool | None = None
    de_metadata_raw: bytes | None = None
    de_radar_tail2: bytes = b"\x01\x00"
    de_stats_extra_stat: int = 0
    de_stats_tail4: bytes = b"\x00\x00\x00\x00"
    de_gangwars_tail28: bytes = b"\x00" * 28
    de_briefs: list[tuple[bytes, bytes, tuple[int, ...]]] | None = None
    de_has_searchlights: bool = False
    de_searchlights_raw: bytes = b"\x00"

    @property
    def checksum_valid(self) -> bool:
        if self.platform == "de":
            return bool(self.de_seal_valid)
        return self.checksum_stored == self.checksum_computed

    @property
    def last_mission_key(self) -> str:
        b16 = self.raw_blocks[16]
        return b16[0x544:0x54C].split(b"\x00")[0].decode("latin1")

    @property
    def money(self) -> int:
        import struct
        return struct.unpack_from("<i", self.raw_blocks[15], 4)[0]
