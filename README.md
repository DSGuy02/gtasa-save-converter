# GTA: San Andreas Save Converter (Classic PC ↔ Classic Android ↔ Definitive Edition)

A zero-dependency, research-grade Python library and CLI tool that **bidirectionally converts, inspects, and verifies** *Grand Theft Auto: San Andreas* save files across **all major ports**:

- **Classic PC** (`GTASAsf*.b`, v1.0 & v2.0)
- **Classic Android Mobile** (`GTASAsf*.b`, War Drum Studios Play Store v2.00–v2.11 & legacy v1.06–v1.08)
- **The Definitive Edition** (`GTASAsf*.sav` / `.slot` / extensionless Switch `GTASAsf*`, **rev 41** Nov 2024+ v1.112 unified PC & Android Netflix/Standalone, **rev 33** launch PC & Nintendo Switch, plus **any custom or future DE build** via `--de-template`)

## Features

- **Full Bidirectional Conversion Across All Formats**:
  - `Classic PC (v1.0 / v2.0)` ↔ `Classic Android (v2.10+ / v1.08)`
  - `Classic PC (v1.0 / v2.0)` ↔ `Definitive Edition (rev 41 / rev 33 / --de-template)`
  - `Classic Android (v2.10+ / v1.08)` ↔ `Definitive Edition (rev 41 / rev 33 / --de-template)`
  - `Definitive Edition rev 33` ↔ `Definitive Edition rev 41` (exact symbol & label migration)
  - `Definitive Edition` ↔ `Definitive Edition` (bit-exact re-sealing & PC / Android `.sav`/`.slot` / Switch extensionless repackaging)
  - `Classic PC v1.0` ↔ `Classic PC v2.0` and `Classic Android v2.10` ↔ `Classic Android v1.08`
- **Exact Binary, Seal & Script Translation** (verified against matching Android v2.10 decompilation, classic PC disassembly, vanilla `main.scm` / `mainV1.scm` / `script.img` / `scriptv1.img` bytecode, Unreal DE `METADATA` symbol tables, and real retail saves):
  - **Definitive Edition Container & MD5 Seal**: Handles the `00 FF 00 FF` binary container, Unreal `FDateTime` UTC timestamps, all 28/29 named sections (`SIMPLE_VARIABLES` through `BRIEFS` + rev 41 `SEARCHLIGHTS`), Unreal `FArchive::SerializeCompressed` zlib `METADATA` decompression/validation, and automatic MD5 integrity sealing (`MD5(zeros(24) || data[24:])`, bytewise-inverted for rev 41 and plain for rev 33).
  - **Dynamic `--de-template` Support**: Supply any existing DE save from your target install (PC, Android Netflix, Android Rockstar Standalone, iOS, Nintendo Switch, or a future Rockstar patch) to clone its exact `METADATA`, revision, version ID, and seal variant, and dynamically remap all global variables (`//Globalvariables V2`) and `MAIN` thread IPs (`//Labels`).
  - **Block 0 / `SIMPLE_VARIABLES`**: Translates Classic PC (312 B, ANSI title + `SYSTEMTIME`), Classic Android (428 B, UTF-16LE GXT key + prefs), and DE (187 B packed Unreal `FArchive` booleans + ASCII GXT key + `FDateTime`), resolving all 128+ official mission/race/stadium GXT keys from `american.gxt`.
  - **Block 1 / `SCRIPTS`**:
    - `Classic PC ↔ Classic Android`: Remaps all **10,893** shared global cells across 28 strictly monotonic segments (`43,808 B ↔ 49,212 B`), initializes `ms_skip` startup globals (`0x1798..0x2CDC`), remaps `OnAMissionFlag` (`1636 ↔ 1632`), aligns 15,586 `MAIN` instruction pairs, and remaps `impexpm` locals (`local[4] = 5.0f`).
    - `Classic Android ↔ DE`: Remaps **12,299 / 12,301** global cells across 42 (rev 33) / 47 (rev 41) strictly monotonic segments (`49,212 B ↔ 49,492 B / 49,536 B`), updates `OnAMissionFlag` (`1632 ↔ 1640`), updates DE's 12 revised `ms_skip` strings & `DEBUG_GAME_TIMER` (`0x18B4`/`0x18B8`), and maps all 89 vanilla `MAIN` threads via `//SyncPoints` & `//Labels` alignment.
    - `DE rev 33 ↔ DE rev 41`: Exact symbol-verified migration of all **12,370** shared global cells (8 segments) and all `MAIN` thread IPs via 342 shared `//Labels`.
  - **Block 2 / `POOLS`**: Translates `CPedSaveStructure` (`396 B ↔ 420 B ↔ 476 B`), `CPlayerPedDataSaveStructure` (`132 B ↔ 136 B`), `CObjectSaveStructure` (`48 B ↔ 52 B ↔ 88 B` with Android v2.10/v1.08 `CEntity::CFlags` auto-detection and rev 41 trailing entity bytes), and DE's 22-byte pre-object pool gap.
  - **Block 9 / `RADAR`, Block 16 / `STATS`, Block 23 / `GANGWARS`, Block 28 / `POSTEFFECTS`, `BRIEFS`**: Translates blip counts (`175 ↔ 250` + DE 2-byte tail), DE's 1,948-byte `STATS` (`+4 B` int stat #343 at `0x4C4` and `+4 B` tail at `0x798` ↔ 1,940 B Classic), `GANGWARS` (`88 B ↔ 96 B ↔ 124 B`), clean `CPostEffects` (348 B), and 20 `BRIEFS` entries (1-string Android ↔ 2-string DE).
  - **19 Passthrough Blocks**: Preserved byte-for-byte across Classic PC, Classic Android, and DE (`GARAGES` & stored vehicles, `GAMELOGIC`, `PATHS`, `PICKUPS`, `RESTART`, `ZONES`, `GANGS`, `CARGENERATORS`, `PLAYERINFO`, `SETPIECES`, `STREAMING`, `PEDTYPE`, `TAGS`, `IPLS`, `SHOPPING`, `STUNTJUMPS`, `ENTRYEXIT`, `RADIO`, `USER_3DMARKERS`).
- **Zero External Dependencies**: Pure Python 3.10+ standard library (`hashlib`, `zlib`, `struct`, etc.).

## Quick Start

Run directly via the wrapper script (no installation required):

```bash
# Inspect any save file (auto-detects Classic PC, Classic Android, or Definitive Edition)
./bin/gtasa-convert inspect path/to/GTASAsf3.sav

# Classic PC (.b) -> Definitive Edition rev 41 (.sav, Nov 2024+ PC & Android Netflix/Standalone)
./bin/gtasa-convert convert GTASAsf1.b GTASAsf1.sav --to de

# Classic Android (.b) -> Definitive Edition rev 41 (.sav)
./bin/gtasa-convert convert GTASAsf1.b GTASAsf1.sav --to de

# Definitive Edition (.sav / .slot / Switch) -> Classic PC (v1.0) or Classic Android (v2.10)
./bin/gtasa-convert convert GTASAsf3.sav GTASAsf3.b --to pc
./bin/gtasa-convert convert GTASAsf3.sav GTASAsf3.b --to android

# Definitive Edition rev 33 (launch PC/Switch) <-> rev 41 (Nov 2024+ PC/Mobile)
./bin/gtasa-convert convert old_r33.sav new_r41.sav --to de --de-version 41
./bin/gtasa-convert convert new_r41.sav old_r33.sav --to de --de-version 33

# Convert to ANY custom/future DE platform build using a donor save from your device
./bin/gtasa-convert convert GTASAsf1.b GTASAsf1.sav --to de --de-template path/to/device_newgame.sav

# Classic PC <-> Classic Android (auto-flips when --to is omitted)
./bin/gtasa-convert convert pc_save.b android_save.b

# Batch-convert a folder of Classic saves -> DE (.sav, .slot, or Switch extensionless)
./bin/gtasa-convert batch "/path/to/GTA San Andreas User Files" ./de_saves --to de
./bin/gtasa-convert batch "/path/to/GTA San Andreas User Files" ./switch_saves --to de --de-extension none

# Verify structure & checksum / MD5 seal of any mix of Classic & DE saves
./bin/gtasa-convert verify GTASAsf*.b GTASAsf*.sav
```

Or install in editable mode with `pip`:

```bash
pip install -e .
gtasa-convert --help
```

## CLI Reference

| Command | Purpose | Key Options |
|---|---|---|
| `gtasa-convert convert <in> <out>` | Convert a single save file | `--to {auto,android,pc,de}`, `--pc-version {1.0,2.0}`, `--android-version {2.10,1.08}`, `--de-version {41,33}`, `--de-template <path>`, `--no-ms-skip`, `-v` |
| `gtasa-convert batch <in_dir> <out_dir>` | Convert all matching saves in a directory | `--pattern auto` (matches `.b`, `.sav`, `.slot`, extensionless Switch `GTASAsf*`), `--to`, `--pc-version`, `--android-version`, `--de-version`, `--de-template`, `--de-extension {.sav,.slot,none}` |
| `gtasa-convert inspect <file>` | Print platform, revision, checksum/MD5 seal, UTC timestamp, `METADATA` symbols, progress, threads, pools, garages | `--json` |
| `gtasa-convert verify <file...>` | Validate binary layout, `METADATA` zlib streams & checksum/MD5 seal (exit 0 if all valid) | — |

### Choosing Target Version Flags

- **`--de-version 41` (default for `--to de`)**: Nov 2024+ **v1.112 / v1.0.113** unified PC & Mobile/Netflix Definitive Edition (inverted MD5 seal, `SEARCHLIGHTS` section, `varSpace = 49,536 B`).
- **`--de-version 33`**: Launch / pre-Nov 2024 PC & Nintendo Switch Definitive Edition (plain MD5 seal, no `SEARCHLIGHTS`, `varSpace = 49,492 B`).
- **`--de-template <any_de_save.sav>`**: Recommended if your DE platform/patch differs from bundled rev 41 or rev 33 (e.g., future updates or platform-specific builds). Start a New Game on your target device, save to any slot, and pass that save to `--de-template`.
- **`--android-version 2.10` (default for `--to android`)**: Current Classic Google Play Store releases (**v2.00–v2.11**, 8-byte `CEntity::CFlags`). Use `1.08` only for legacy 32-bit APKs (**v1.06–v1.08**). Auto-detected when reading.

## Where to Place Save Files

- **Classic PC (Windows)**:
  ```text
  %USERPROFILE%\Documents\GTA San Andreas User Files\GTASAsf1.b .. GTASAsf8.b
  ```
- **Classic Android (Non-Definitive Edition)**:
  ```text
  /sdcard/Android/data/com.rockstargames.gtasa/files/GTASAsf1.b .. GTASAsf8.b
  ```
- **Definitive Edition – PC (Rockstar Games Launcher / Steam / Epic)**:
  ```text
  %USERPROFILE%\Documents\Rockstar Games\GTA San Andreas Definitive Edition\Profiles\<PROFILE_ID>\GTASAsf1.sav .. GTASAsf8.sav
  ```
- **Definitive Edition – Android (Netflix / Rockstar Standalone)**:
  ```text
  # Netflix Edition
  /sdcard/Android/data/com.netflix.NGP.GTASanAndreasDefinitiveEdition/files/UE4Game/Gameface/Gameface/Saved/SaveGames/GTASAsf1.sav .. GTASAsf8.sav

  # Rockstar Standalone Edition
  /sdcard/Android/data/com.rockstargames.gtasa.de/files/UE4Game/Gameface/Gameface/Saved/SaveGames/GTASAsf1.sav .. GTASAsf8.sav
  ```
  *(Mobile backup wrappers using the `.slot` extension contain the exact same binary format as `.sav`.)*
- **Definitive Edition – Nintendo Switch (via JKSV / Checkpoint)**:
  ```text
  GTASAsf1 .. GTASAsf8   (identical binary format without the .sav extension; use --de-extension none in batch mode)
  ```

> **Tip**: Always copy converted saves into **manual safehouse slots 1–8** (`GTASAsf1`–`GTASAsf8`), not autosave/checkpoint slots (`9` or `10`), and always back up your existing saves first.

## Compatibility & Limitations

- **Vanilla scripts only**: Designed for unmodified vanilla `main.scm` / `mainV1.scm` scripts. Saves from total-conversion or custom SCM mods are safely rejected rather than emitting corrupted files. External non-SCM sidecar mods (such as `RepairGTASaveExtender*.dat`) do not affect conversion.
- **San Andreas only**: *GTA III* (DE rev 12/16) and *GTA: Vice City* (DE rev 15) saves are explicitly detected and rejected with a clear error message.
- **Manual safehouse saves for cross-edition conversion**: Mid-mission checkpoint saves (`GTASAsf10.b`) and autosave/odd-job saves (`GTASAsf9.b`, `GTASAsf9.sav`) contain engine-specific mid-task pool payloads and cannot be converted between Classic and Definitive Edition (or across DE rev 33 ↔ rev 41). Save at a safehouse in slots 1–8 before converting. (Same-revision DE autosaves can still be inspected, verified, and re-sealed losslessly.)
- **Loose street vehicles**: Loose street vehicles parked outside garages in `POOLS` are omitted during cross-edition conversions (`Android ↔ PC`, `DE ↔ Classic`, `DE rev 33 ↔ rev 41`), while **all vehicles stored in safehouse garages (`GARAGES` / Block 3)** are preserved 100% identically in every direction.

## Running Tests & Regenerating Mapping Tables

```bash
# Run unit tests (zero external dependencies; works on a fresh clone)
python3 -m unittest discover -s tests -v

# Run full round-trip fixture suite (if you have local Classic/DE save fixtures)
GTASA_USER_SAVES_DIR=/path/to/pc_saves \
GTASA_FIXTURES_DIR=/path/to/classic_fixtures \
GTASA_DE_FIXTURES_DIR=/path/to/de_fixtures \
python3 -m unittest discover -s tests -v

# Regenerate data/mappings.json and DE METADATA templates from vanilla assets (optional; bundled)
python3 scripts/generate_mappings.py \
  --scratch /path/to/classic_assets \
  --de-assets /path/to/de_reference_saves \
  --out gtasa_save_converter/data/mappings.json
```
