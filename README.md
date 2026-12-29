# GTA: San Andreas Save Converter (PC ↔ Android)

A zero-dependency, research-grade Python library and CLI tool that **bidirectionally converts** Grand Theft Auto: San Andreas save files (`GTASAsf*.b`) between the **classic PC port** (v1.0 / v2.0, non-Definitive Edition) and the **Android Mobile port** (War Drum Studios port, v2.00–v2.11 Play Store and legacy v1.06–v1.08, non-Definitive Edition).

## Features

- **Full Bidirectional Conversion**:
  - `PC (v1.0 / v2.0) → Android (v2.10+ / v1.08)`
  - `Android (v2.10+ / v1.08) → PC (v1.0 / v2.0)`
  - `PC v1.0 ↔ PC v2.0` and `Android v2.10 ↔ Android v1.08` layout conversion
- **Exact Binary & Script Translation** (verified against matching Android v2.10 decompilation, classic PC disassembly, vanilla `main.scm` / `mainV1.scm` / `script.img` / `scriptv1.img` bytecode, and real saves):
  - **Block 0 (`CSimpleVariables`)**: Translates version IDs, 100-byte ANSI display title ↔ 200-byte UTF-16LE GXT mission key (using all 128+ official mission/race/stadium GXT keys from `american.gxt`), Windows `SYSTEMTIME` ↔ Android `FrontEndMenuManager` preferences & `CPIndex`.
  - **Block 1 (`CTheScripts`)**: Remaps all **10,893** shared global script variables across 28 strictly monotonic 1-to-1 contiguous segments (`43,808 B ↔ 49,212 B`), initializes Mobile's static `ms_skip` startup table (`0x1798..0x2CDC`) and dynamic game-time global (`0x1860`), remaps `OnAMissionFlag` (`1636 ↔ 1632`), translates every active `MAIN` thread's instruction pointer & return stack via two-pass SCM bytecode alignment, remaps `impexpm` thread locals (`local[4] = 5.0f` shift), manages Mobile-only threads (`ms_skip`, `tplayer`, `adbug`), and writes `SaveGameStateType = 6` (`eNormalSave`), `CScriptResourceManager`, and `IsOddJob = 0`.
  - **Block 2 (`CPools`)**: Translates `CPedSaveStructure` (`396 B ↔ 420 B` with heading & flags), `CPlayerPedDataSaveStructure` (`132 B ↔ 136 B` with `m_fMultiplier`), Android's `CVehiclePool` + 4 trailing handles, and `CObjectSaveStructure` (`48 B ↔ 52 B`) with **automatic detection and selection of Android v2.00–v2.11 vs legacy v1.06–v1.08 8-byte/4-byte `CEntity::CFlags` struct alignment**.
  - **Block 9 (`CRadar`)**: Expands/trims radar blip array (`175 ↔ 250` × 40-byte records).
  - **Block 23 (`CGangWars`)**: Adds/strips Android's 8-byte tail (`88 B ↔ 96 B`).
  - **Block 28 (`CPostEffects`) & `SaveBriefs`**: Generates clean stock Android `CPostEffects` (348 B, zeroed stack padding) and 20 `SaveBriefs` entries on `PC → Android`; parses and strips them on `Android → PC`.
  - **Blocks 3–8, 10–22, 24–27**: Preserved byte-for-byte (garages & stored vehicles, stats, pickups, zones, gang territories, spray tags, unique stunt jumps, entry/exits, streaming, shopping, radio, etc.).
  - **Checksums & Padding**: Computes exact 32-bit unsigned byte-sum checksums and exact platform sizes (`202,752 B` PC / `195,000 B` standard Android).
- **Zero External Dependencies**: Pure Python 3.10+ standard library.

## Quick Start

Run directly via the wrapper script (no installation required):

```bash
# Inspect a save file (auto-detects PC or Android)
./bin/gtasa-convert inspect path/to/GTASAsf1.b

# Convert a single save (auto-flips PC <-> Android)
./bin/gtasa-convert convert path/to/GTASAsf1.b out/GTASAsf1.b

# Batch-convert an entire save folder from PC -> Android (Play Store v2.00/v2.10/v2.11)
./bin/gtasa-convert batch "/path/to/GTA San Andreas User Files" ./android_saves --to android

# Batch-convert from Android -> PC (v1.0)
./bin/gtasa-convert batch ./android_saves ./pc_saves --to pc --pc-version 1.0

# Verify structure & checksum of one or more saves
./bin/gtasa-convert verify out/GTASAsf*.b
```

Or install in editable mode with `pip`:

```bash
pip install -e .
gtasa-convert --help
```

## CLI Reference

| Command | Purpose | Key Options |
|---|---|---|
| `gtasa-convert convert <in> <out>` | Convert a single save file | `--to {auto,android,pc}`, `--pc-version {1.0,2.0}`, `--android-version {2.10,1.08}`, `--no-ms-skip`, `-v` |
| `gtasa-convert batch <in_dir> <out_dir>` | Convert all matching saves in a directory | `--pattern "GTASAsf*.b"`, `--to`, `--pc-version`, `--android-version` |
| `gtasa-convert inspect <file>` | Print metadata, progress, threads, pools, garages, checksum | `--json` |
| `gtasa-convert verify <file...>` | Validate binary layout & checksum (exit 0 if all valid) | — |

### Choosing `--android-version`

- **`--android-version 2.10` (default)**: Use for current Google Play Store releases (**v2.00, v2.10, v2.11**, 64-bit ARM64 builds where `CEntity::CFlags` is 8 bytes).
- **`--android-version 1.08`**: Use only for legacy 32-bit Android APKs (**v1.06–v1.08** where `CEntity::CFlags` is 4 bytes). When converting *from* Android to PC, the parser **auto-detects** `2.10` vs `1.08` automatically.

## Where to Place Save Files

- **Classic PC (Windows)**:
  ```text
  %USERPROFILE%\Documents\GTA San Andreas User Files\GTASAsf1.b .. GTASAsf8.b
  ```
- **Android (Non-Definitive Edition)**:
  ```text
  /sdcard/Android/data/com.rockstargames.gtasa/files/GTASAsf1.b .. GTASAsf8.b
  ```
  *(On Android 11+, use a scoped-storage file manager such as FV File Manager / ZArchiver with Shizuku, or copy over USB via `adb push` / MTP from a PC.)*

> **Note on slots 9 and 10 on Android**: `GTASAsf9.b` is Android's autosave/resume slot and `GTASAsf10.b` is the mission checkpoint slot. Always copy converted PC saves into manual slots **`GTASAsf1.b` through `GTASAsf8.b`**, and always back up your existing saves first.

## Compatibility & Limitations

- **Vanilla scripts only**: Designed for unmodified `main.scm` (PC v1.0 / v2.0) and `mainV1.scm` (Android). Saves made with total-conversion or custom `main.scm` mods (different `ScriptSpace` size or custom threads) are rejected safely rather than producing corrupt saves. External non-SCM sidecar mods (like `RepairGTASaveExtender*.dat`) do not affect `.b` conversion.
- **Not for Definitive Edition**: *GTA: The Trilogy – The Definitive Edition* (Unreal Engine / Netflix / Play Store DE) uses a different save container format (`GTASAsf*.sav`) and is not supported.
- **No mid-mission / checkpoint Android → PC**: Classic PC has no mid-mission checkpoint save format. If you try to convert an Android checkpoint or mid-mission autosave (`GTASAsf9.b` / `GTASAsf10.b`), the tool detects it and tells you to save at a safehouse on Android first.
- **Loose street vehicles (`Android → PC`)**: Android saves nearby loose street vehicles in Block 2; classic PC does not. All vehicles stored in **safehouse garages (Block 3)** are preserved 100% identically in both directions.

## Running Tests & Regenerating Mapping Tables

```bash
# Run full test suite (zero external dependencies; also compatible with pytest)
python3 -m unittest discover -s tests -v

# Regenerate data/mappings.json from vanilla SCM/GXT assets (optional; precomputed JSON is bundled)
python3 scripts/generate_mappings.py --scratch /path/to/assets --out gtasa_save_converter/data/mappings.json
```
