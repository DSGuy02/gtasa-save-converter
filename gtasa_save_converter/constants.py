"""Format constants and platform profiles for GTA: San Andreas save files."""
from __future__ import annotations

BLOCK_TAG = b"BLOCK"

# Standard file sizes (bytes)
PC_FILE_SIZE = 202_752          # 0x31800 (4 x 51,200 work buffer? Actually 0x31800 exact)
ANDROID_WORK_BUFFER = 65_000
ANDROID_DEFAULT_FILE_SIZE = 195_000  # 3 x 65,000

# Block 0 body sizes (excluding 5-byte "BLOCK" tag)
PC_BLOCK0_BODY_SIZE = 312       # 0x138
ANDROID_BLOCK0_BODY_SIZE = 428  # 0x1AC

# Block 0 version IDs (CRC-32 / build hashes)
PC_VERSION_IDS = {
    0x35DA8175: "pc_v1.0_unmodified",
    0x65F3E583: "pc_v1.0_modified",
    0x9A6EBE58: "pc_v1.01_unmodified",
    0x9345765E: "pc_v1.01_modified",
    0xFD148DF6: "pc_v2.0_unmodified",
    0x5D31CC22: "pc_v2.0_german",
}
ANDROID_VERSION_ID_V4 = 0x147728C3   # CKeyGen::GetKey("GTASA4") - Mobile v1.06+ .. v2.11
ANDROID_VERSION_IDS = {
    0x147728C3: 4,  # Current Android (v1.06+ through v2.11): Block 28 + 250 blips
    0x8A13BD60: 3,  # Legacy v3: Block 28 + 175 blips
    0xFD148DF6: 2,  # Legacy v2 (v1.05-)
}

DEFAULT_PC_V1_VERSION_ID = 0x35DA8175
DEFAULT_PC_V2_VERSION_ID = 0xFD148DF6

# Block 1 SCM sizes
PC_VAR_SPACE_SIZE = 43_808      # 0xAB20
ANDROID_VAR_SPACE_SIZE = 49_212 # 0xC03C
PC_V1_MAIN_SIZE = 0x2F662       # 194,146
PC_V2_MAIN_SIZE = 0x2F64D       # 194,125
ANDROID_MAIN_SIZE = 0x40065     # 262,245

PC_THREAD_SIZE = 262            # 0x106
ANDROID_THREAD_SIZE = 298       # 0x12A
BLOCK1_FIXED_MIDDLE_SIZE = 2290 # 70*20 + 4 + 4 + 25*16 + 20*8 + 20*4 + 10*8 + 8*20 + 2

# Block 2 struct sizes
PC_PED_BODY_SIZE = 396          # 0x18C
ANDROID_PED_BODY_SIZE = 420     # 0x1A4
PC_PLAYER_EXT_BODY_SIZE = 132   # 0x84
ANDROID_PLAYER_EXT_BODY_SIZE = 136  # 0x88
PC_OBJECT_BODY_SIZE = 48        # 0x30
ANDROID_OBJECT_BODY_SIZE = 52   # 0x34

# Block 9 CRadar blip counts
PC_RADAR_BLIPS = 175
ANDROID_RADAR_BLIPS_V4 = 250
RADAR_BLIP_SIZE = 40

# Block 23 CGangWars body sizes
PC_GANGWARS_BODY_SIZE = 88      # 0x58
ANDROID_GANGWARS_BODY_SIZE = 96 # 0x60

# Block 28 CPostEffects body size
ANDROID_POSTEFFECTS_BODY_SIZE = 348

# Vehicle model IDs without CDamageManager on Android (bikes, bicycles, boats, trains)
VEHICLE_IDS_BIKE_BMX_BOAT = frozenset({
    # Bikes
    448, 461, 462, 463, 468, 521, 522, 523, 581, 586,
    # Bicycles
    481, 509, 510,
    # Boats
    430, 446, 452, 453, 454, 472, 473, 484, 493, 595,
})
VEHICLE_IDS_TRAIN = frozenset({449, 537, 538, 569, 570, 590})

# Default Android front-end preferences for Block 0 (+384..+415) when converting from PC
DEFAULT_ANDROID_PREFS = {
    "blur_on": 1,
    "music_volume": 64,
    "sfx_volume": 64,
    "use_vibration": 1,
    "radio_station": 2,
    "show_subtitles": 1,
    "language": 0,          # English
    "use_widescreen": 0,
    "screen_x_offset": 0,
    "screen_y_offset": 0,
    "display_hud": 1,
    "radar_mode": 0,
    "use_bass": 1,
    "auto_retune": 1,
    "audio_output_mode": 1,
}
