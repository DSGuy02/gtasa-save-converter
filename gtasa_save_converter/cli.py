"""Command-line interface for gtasa-save-converter."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

from . import __version__
from .constants import DE_REVISION_33, DE_REVISION_41
from .converter import (
    ConversionError,
    convert_save_file,
    load_mappings,
)
from .de_container import (
    decompress_ue_metadata,
    fdatetime_to_datetime,
    parse_de_symbol_table,
)
from .parser import SaveFormatError, parse_save_file

_AUTO_SAVE_NAME_RE = re.compile(r"^GTASAsf\d+(?:\.(?:b|sav|slot))?$", re.IGNORECASE)


def _format_inspect(path: Path, as_json: bool = False) -> int:
    save = parse_save_file(path)
    m = load_mappings()

    player = save.block02.peds[0] if save.block02.peds else None
    mo, dy, hr, mn, wd = save.block00.game_clock
    weekdays = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
    wd_str = weekdays[wd] if 0 <= wd < 7 else str(wd)

    title_display = save.block00.save_name
    if save.platform in ("android", "de"):
        resolved = m["gxt_key_to_title"].get(title_display.upper())
        if resolved:
            title_display = f"{title_display} ({resolved})"

    b3 = save.raw_blocks[3]
    n_garages = struct.unpack_from("<I", b3, 0)[0]
    stored_cars = 0
    for i in range(80):
        model_id = struct.unpack_from("<H", b3, 0x27 + i * 64 + 0x12)[0]
        if model_id != 0:
            stored_cars += 1

    b16 = save.raw_blocks[16]
    progress_made, total_progress = struct.unpack_from("<ff", b16, 0)
    missions_passed = struct.unpack_from("<i", b16, 0x1B4)[0]
    times_cheated = struct.unpack_from("<i", b16, 0x18C)[0]
    active_blips = sum(1 for b in save.radar_blips if struct.unpack_from("<H", b, 37)[0] & 0x0002)

    is_mission_or_auto = (
        save.block02.is_mission_save
        or save.block02.de_is_autosave_pool
        or save.block01.is_odd_job == 1
        or any(t.is_mission for t in save.block01.threads)
    )

    de_info: dict = {}
    if save.platform == "de":
        ts_utc = fdatetime_to_datetime(save.block00.de_timestamp_ticks).isoformat()
        meta_sha = hashlib.sha256(save.de_metadata_raw).hexdigest() if save.de_metadata_raw else None
        sym_counts = None
        if save.de_metadata_raw:
            sym = parse_de_symbol_table(
                decompress_ue_metadata(save.de_metadata_raw),
                save.block01.var_space_size,
                save.block01.main_script_size,
                metadata_sha256=meta_sha or "",
            )
            sym_counts = {
                "globals": sym.global_count,
                "labels": sym.label_count,
                "sync_points": sym.sync_point_count,
                "missions": sym.mission_count,
                "streamed": sym.streamed_count,
            }
        de_info = {
            "de_revision": save.de_revision,
            "de_seal_variant": save.de_seal_variant,
            "de_seal_valid": save.de_seal_valid,
            "de_seal_hex": save.de_seal_stored.hex() if save.de_seal_stored else None,
            "de_timestamp_utc": ts_utc,
            "de_has_searchlights": save.de_has_searchlights,
            "de_metadata_sha256": meta_sha,
            "de_metadata_symbols": sym_counts,
        }

    info = {
        "file": str(path),
        "file_size": save.file_size,
        "platform": save.platform,
        "pc_version": save.pc_version,
        "android_layout": save.android_layout,
        "android_format_version": save.android_format_version,
        **de_info,
        "version_id": f"0x{save.block00.version_id:08X}",
        "checksum_valid": save.checksum_valid,
        "checksum_stored": (
            save.de_seal_stored.hex()
            if (save.platform == "de" and save.de_seal_stored)
            else f"0x{save.checksum_stored:08X}"
        ),
        "checksum_computed": (
            None if save.platform == "de" else f"0x{save.checksum_computed:08X}"
        ),
        "save_title": title_display,
        "last_mission_key": save.last_mission_key,
        "money": save.money,
        "in_game_clock": f"{mo:02d}/{dy:02d} {hr:02d}:{mn:02d} ({wd_str})",
        "game_time_ms": save.block00.game_time_ms,
        "current_town": save.block00.current_town,
        "current_interior": save.block00.current_interior,
        "has_ever_cheated": save.block00.has_ever_cheated,
        "times_cheated": times_cheated,
        "missions_passed": missions_passed,
        "progress": f"{progress_made:.1f} / {total_progress:.1f}",
        "player_pos": [round(c, 2) for c in player.pos] if player else None,
        "player_health": round(player.health, 1) if player else None,
        "player_armor": round(player.armor, 1) if player else None,
        "script_var_space_bytes": save.block01.var_space_size,
        "scm_main_size": f"0x{save.block01.main_script_size:X}",
        "active_threads": len(save.block01.threads),
        "thread_names": [t.name for t in save.block01.threads],
        "is_mission_or_checkpoint_save": is_mission_or_auto,
        "peds": len(save.block02.peds),
        "world_vehicles": save.block02.vehicle_count,
        "objects": len(save.block02.objects),
        "garages": n_garages,
        "stored_garage_vehicles": stored_cars,
        "radar_blips_active": f"{active_blips} / {len(save.radar_blips)}",
    }

    if as_json:
        print(json.dumps(info, indent=2))
        return 0

    if save.platform == "pc":
        plat_detail = f"Classic PC (v{save.pc_version})"
    elif save.platform == "android":
        plat_detail = f"Classic Android (v{save.android_format_version}, layout {save.android_layout})"
    else:
        rev_note = (
            "Nov 2024+ unified PC/Mobile"
            if save.de_revision == DE_REVISION_41
            else ("Launch/pre-2024 PC/Switch" if save.de_revision == DE_REVISION_33 else "Custom")
        )
        plat_detail = f"Definitive Edition (rev {save.de_revision} - {rev_note})"

    print(f"File:           {path}")
    print(f"Platform:       {plat_detail} | Version ID: {info['version_id']}")
    if save.platform == "de":
        seal_hex = (save.de_seal_stored.hex()[:16] + "...") if save.de_seal_stored else "(none)"
        print(
            f"Size / Seal:    {save.file_size:,} bytes | MD5 Seal ({save.de_seal_variant}): "
            f"{seal_hex} ({'OK' if save.checksum_valid else 'MISMATCH!'})"
        )
        print(f"Saved (UTC):    {de_info['de_timestamp_utc']}")
        if de_info.get("de_metadata_symbols"):
            sc = de_info["de_metadata_symbols"]
            print(
                f"METADATA:       {sc['globals']:,} globals, {sc['labels']:,} labels, "
                f"{sc['sync_points']:,} SyncPoints | SHA-256: {de_info['de_metadata_sha256'][:16]}..."
            )
    else:
        print(
            f"Size / Sum:     {save.file_size:,} bytes | Checksum: {info['checksum_stored']} "
            f"({'OK' if save.checksum_valid else 'MISMATCH!'})"
        )
    print(f"Save Title:     {title_display}  [GXT key: {save.last_mission_key or '(none)'}]")
    print(
        f"Progress:       {missions_passed} missions passed | {progress_made:.1f}/{total_progress:.1f} | "
        f"Cheated: {save.block00.has_ever_cheated} ({times_cheated}x)"
    )
    print(f"Money / Clock:  ${save.money:,} | In-game: {info['in_game_clock']} | Interior: {save.block00.current_interior}")
    if player:
        print(f"Player:         HP={player.health:.1f}, Armor={player.armor:.1f}, Pos=({player.pos[0]:.1f}, {player.pos[1]:.1f}, {player.pos[2]:.1f})")
    print(f"Scripts:        varSpace={save.block01.var_space_size} B, mainSize={info['scm_main_size']}, {len(save.block01.threads)} threads")
    print(f"  Threads:      {', '.join(t.name for t in save.block01.threads)}")
    print(f"World / Pools:  {len(save.block02.peds)} ped(s), {save.block02.vehicle_count} loose vehicle(s), {len(save.block02.objects)} object(s)")
    print(f"Garages/Radar:  {stored_cars} stored vehicle(s) across {n_garages} garages | {active_blips}/{len(save.radar_blips)} active blips")
    if is_mission_or_auto:
        print("Notice:         Autosave / mid-mission / checkpoint save (requires manual safehouse save for Classic conversion).")
    return 0


def _platform_tag(save) -> str:
    if save.platform == "pc":
        return f"pc-v{save.pc_version}"
    if save.platform == "android":
        return f"android-{save.android_layout}"
    return f"de-r{save.de_revision}"


def _cmd_verify(args: argparse.Namespace) -> int:
    ok_all = True
    for p_str in args.files:
        p = Path(p_str)
        try:
            save = parse_save_file(p)
            if save.checksum_valid:
                status = "OK"
            else:
                status = "BAD_SEAL" if save.platform == "de" else "BAD_CHECKSUM"
                ok_all = False
            plat = _platform_tag(save)
            print(
                f"[{status:12s}] {p.name:24s} ({plat:12s}, {save.file_size:7d} B, "
                f"{len(save.block01.threads):2d} threads, title={save.block00.save_name!r})"
            )
        except Exception as exc:
            ok_all = False
            print(f"[INVALID     ] {p.name:24s} -> {exc}", file=sys.stderr)
    return 0 if ok_all else 1


def _integrity_summary(save) -> str:
    if save.platform == "de":
        seal_hex = (save.de_seal_stored.hex()[:12] + "...") if save.de_seal_stored else "none"
        return f"Seal({save.de_seal_variant}): {seal_hex} (OK)"
    return f"Checksum: 0x{save.checksum_stored:08X} (OK)"


def _cmd_convert(args: argparse.Namespace) -> int:
    in_path = Path(args.input)
    out_path = Path(args.output)
    res = convert_save_file(
        in_path,
        out_path,
        target=args.to,
        pc_version=args.pc_version,
        android_layout=args.android_version,
        de_revision=args.de_version,
        de_template=args.de_template,
        add_ms_skip=not args.no_ms_skip,
    )
    # Re-parse output to guarantee structural + checksum/seal integrity!
    verified = parse_save_file(out_path)
    assert verified.checksum_valid, "Internal error: generated checksum/seal mismatch!"

    print(
        f"Converted {in_path.name} ({res.source_platform.upper()}) -> {out_path} ({_platform_tag(verified).upper()})"
    )
    print(
        f"  Title: {verified.block00.save_name!r} | Size: {verified.file_size:,} B | "
        f"{_integrity_summary(verified)} | Threads: {len(verified.block01.threads)}"
    )
    if args.verbose:
        print(f"  Stats: {json.dumps(res.stats)}")
    for w in res.warnings:
        print(f"  WARNING: {w}", file=sys.stderr)
    return 0


def _batch_output_name(src_file: Path, target_platform: str, de_extension: str) -> str:
    stem = src_file.stem if src_file.suffix.lower() in (".b", ".sav", ".slot") else src_file.name
    if target_platform == "de":
        if de_extension == "none":
            return stem
        return f"{stem}{de_extension}"
    return f"{stem}.b"


def _cmd_batch(args: argparse.Namespace) -> int:
    in_dir = Path(args.input_dir)
    out_dir = Path(args.output_dir)
    if not in_dir.is_dir():
        print(f"Error: {in_dir} is not a directory.", file=sys.stderr)
        return 2

    if args.pattern == "auto":
        files = sorted(p for p in in_dir.iterdir() if p.is_file() and _AUTO_SAVE_NAME_RE.match(p.name))
    else:
        files = sorted(p for p in in_dir.glob(args.pattern) if p.is_file())

    if not files:
        print(f"No save files matching {args.pattern!r} found in {in_dir}.", file=sys.stderr)
        return 1

    out_dir.mkdir(parents=True, exist_ok=True)
    ok = 0
    failed = 0
    for f in files:
        try:
            probe = parse_save_file(f)
            resolved_target = (
                ("android" if probe.platform == "pc" else "pc")
                if args.to == "auto"
                else args.to
            )
            dst = out_dir / _batch_output_name(f, resolved_target, args.de_extension)
            res = convert_save_file(
                f,
                dst,
                target=args.to,
                pc_version=args.pc_version,
                android_layout=args.android_version,
                de_revision=args.de_version,
                de_template=args.de_template,
                add_ms_skip=not args.no_ms_skip,
            )
            verified = parse_save_file(dst)
            assert verified.checksum_valid
            print(
                f"[OK  ] {f.name:18s} -> {dst.name:18s} ({_platform_tag(probe):11s} -> {_platform_tag(verified):11s}) "
                f"title={verified.block00.save_name!r:20s} {verified.file_size:7d} B"
            )
            for w in res.warnings:
                print(f"       WARNING: {w}", file=sys.stderr)
            ok += 1
        except (SaveFormatError, ConversionError) as exc:
            print(f"[SKIP] {f.name:18s} -> {exc}", file=sys.stderr)
            failed += 1

    print(f"\nDone: {ok} converted, {failed} skipped/failed. Output directory: {out_dir}")
    return 0 if failed == 0 else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="gtasa-convert",
        description=(
            "Bidirectional GTA: San Andreas save file converter "
            "(Classic PC <-> Classic Android <-> Definitive Edition PC/Android/Switch)."
        ),
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    # convert
    p_conv = sub.add_parser("convert", help="Convert a single save file (Classic PC <-> Classic Android <-> DE).")
    p_conv.add_argument("input", help="Path to source save file (GTASAsf*.b, GTASAsf*.sav, .slot, or Switch file)")
    p_conv.add_argument("output", help="Path to write converted save file")
    p_conv.add_argument(
        "--to",
        choices=["auto", "android", "pc", "de"],
        default="auto",
        help="Target platform (default: auto: PC->Android, Android->PC, DE->PC)",
    )
    p_conv.add_argument(
        "--pc-version",
        choices=["1.0", "2.0"],
        default="1.0",
        help="Target Classic PC script version when outputting PC saves (default: 1.0)",
    )
    p_conv.add_argument(
        "--android-version",
        choices=["2.10", "1.08"],
        default="2.10",
        help="Target Classic Android object layout: 2.10 (Play Store v2.00-v2.11, default) or 1.08 (legacy APK)",
    )
    p_conv.add_argument(
        "--de-version",
        type=int,
        choices=[DE_REVISION_41, DE_REVISION_33],
        default=DE_REVISION_41,
        help="Target Definitive Edition revision: 41 (Nov 2024+ v1.112 PC & Mobile/Netflix, default) or 33 (launch PC/Switch)",
    )
    p_conv.add_argument(
        "--de-template",
        type=Path,
        default=None,
        help=(
            "Optional reference DE save (.sav/.slot/Switch) from your target install; clones its METADATA, "
            "revision, and seal variant, and dynamically remaps globals/labels for any DE build or future patch"
        ),
    )
    p_conv.add_argument(
        "--no-ms-skip",
        action="store_true",
        help="Do not spawn idle ms_skip thread when converting PC -> Android/DE",
    )
    p_conv.add_argument("-v", "--verbose", action="store_true", help="Print detailed conversion statistics")
    p_conv.set_defaults(func=_cmd_convert)

    # batch
    p_batch = sub.add_parser("batch", help="Convert all GTA:SA save files in a directory.")
    p_batch.add_argument("input_dir", help="Directory containing source save files")
    p_batch.add_argument("output_dir", help="Directory to write converted save files")
    p_batch.add_argument(
        "--pattern",
        default="auto",
        help="Glob pattern (default: auto matches GTASAsf*.b, GTASAsf*.sav, GTASAsf*.slot, and extensionless Switch GTASAsf*)",
    )
    p_batch.add_argument("--to", choices=["auto", "android", "pc", "de"], default="auto")
    p_batch.add_argument("--pc-version", choices=["1.0", "2.0"], default="1.0")
    p_batch.add_argument("--android-version", choices=["2.10", "1.08"], default="2.10")
    p_batch.add_argument("--de-version", type=int, choices=[DE_REVISION_41, DE_REVISION_33], default=DE_REVISION_41)
    p_batch.add_argument("--de-template", type=Path, default=None)
    p_batch.add_argument(
        "--de-extension",
        choices=[".sav", ".slot", "none"],
        default=".sav",
        help="Output filename extension for DE batch targets: .sav (PC/Android, default), .slot, or none (Nintendo Switch)",
    )
    p_batch.add_argument("--no-ms-skip", action="store_true")
    p_batch.set_defaults(func=_cmd_batch)

    # inspect
    p_insp = sub.add_parser("inspect", help="Inspect a Classic PC, Classic Android, or Definitive Edition save file.")
    p_insp.add_argument("file", help="Path to save file (.b, .sav, .slot, or Switch file)")
    p_insp.add_argument("--json", action="store_true", help="Emit JSON output")
    p_insp.set_defaults(func=lambda a: _format_inspect(Path(a.file), as_json=a.json))

    # verify
    p_ver = sub.add_parser("verify", help="Validate structure and checksum/MD5 seal of one or more save files.")
    p_ver.add_argument("files", nargs="+", help="Save file(s) to verify")
    p_ver.set_defaults(func=_cmd_verify)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (SaveFormatError, ConversionError, FileNotFoundError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
