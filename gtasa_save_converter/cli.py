"""Command-line interface for gtasa-save-converter."""
from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

from . import __version__
from .converter import (
    ConversionError,
    convert_save_file,
    load_mappings,
)
from .parser import SaveFormatError, parse_save_file


def _format_inspect(path: Path, as_json: bool = False) -> int:
    save = parse_save_file(path)
    m = load_mappings()

    player = save.block02.peds[0] if save.block02.peds else None
    mo, dy, hr, mn, wd = save.block00.game_clock
    weekdays = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
    wd_str = weekdays[wd] if 0 <= wd < 7 else str(wd)

    title_display = save.block00.save_name
    if save.platform == "android":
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

    info = {
        "file": str(path),
        "file_size": save.file_size,
        "platform": save.platform,
        "pc_version": save.pc_version,
        "android_layout": save.android_layout,
        "android_format_version": save.android_format_version,
        "version_id": f"0x{save.block00.version_id:08X}",
        "checksum_valid": save.checksum_valid,
        "checksum_stored": f"0x{save.checksum_stored:08X}",
        "checksum_computed": f"0x{save.checksum_computed:08X}",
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
        "is_mission_or_checkpoint_save": save.block02.is_mission_save or any(t.is_mission for t in save.block01.threads),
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

    plat_detail = (
        f"Classic PC (v{save.pc_version})"
        if save.platform == "pc"
        else f"Android Mobile (v{save.android_format_version}, layout {save.android_layout})"
    )
    print(f"File:           {path}")
    print(f"Platform:       {plat_detail} | Version ID: {info['version_id']}")
    print(f"Size / Sum:     {save.file_size:,} bytes | Checksum: {info['checksum_stored']} ({'OK' if save.checksum_valid else 'MISMATCH!'})")
    print(f"Save Title:     {title_display}  [GXT key: {save.last_mission_key or '(none)'}]")
    print(f"Progress:       {missions_passed} missions passed | {progress_made:.1f}/{total_progress:.1f} | Cheated: {save.block00.has_ever_cheated} ({times_cheated}x)")
    print(f"Money / Clock:  ${save.money:,} | In-game: {info['in_game_clock']} | Interior: {save.block00.current_interior}")
    if player:
        print(f"Player:         HP={player.health:.1f}, Armor={player.armor:.1f}, Pos=({player.pos[0]:.1f}, {player.pos[1]:.1f}, {player.pos[2]:.1f})")
    print(f"Scripts:        varSpace={save.block01.var_space_size} B, mainSize={info['scm_main_size']}, {len(save.block01.threads)} threads")
    print(f"  Threads:      {', '.join(t.name for t in save.block01.threads)}")
    print(f"World / Pools:  {len(save.block02.peds)} ped(s), {save.block02.vehicle_count} loose vehicle(s), {len(save.block02.objects)} object(s)")
    print(f"Garages/Radar:  {stored_cars} stored vehicle(s) across {n_garages} garages | {active_blips}/{len(save.radar_blips)} active blips")
    if info["is_mission_or_checkpoint_save"]:
        print("Notice:         Mid-mission / checkpoint save (not convertible to classic PC).")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    ok_all = True
    for p_str in args.files:
        p = Path(p_str)
        try:
            save = parse_save_file(p)
            status = "OK" if save.checksum_valid else "BAD_CHECKSUM"
            if not save.checksum_valid:
                ok_all = False
            plat = f"pc-v{save.pc_version}" if save.platform == "pc" else f"android-{save.android_layout}"
            print(f"[{status:12s}] {p.name:20s} ({plat:12s}, {save.file_size:7d} B, {len(save.block01.threads):2d} threads, title={save.block00.save_name!r})")
        except Exception as exc:
            ok_all = False
            print(f"[INVALID     ] {p.name:20s} -> {exc}", file=sys.stderr)
    return 0 if ok_all else 1


def _cmd_convert(args: argparse.Namespace) -> int:
    in_path = Path(args.input)
    out_path = Path(args.output)
    res = convert_save_file(
        in_path,
        out_path,
        target=args.to,
        pc_version=args.pc_version,
        android_layout=args.android_version,
        add_ms_skip=not args.no_ms_skip,
    )
    # Re-parse output to guarantee structural + checksum integrity!
    verified = parse_save_file(out_path)
    assert verified.checksum_valid, "Internal error: generated checksum mismatch!"

    print(
        f"Converted {in_path.name} ({res.source_platform.upper()}) -> {out_path} ({res.target_platform.upper()})"
    )
    print(
        f"  Title: {verified.block00.save_name!r} | Size: {verified.file_size:,} B | "
        f"Checksum: 0x{verified.checksum_stored:08X} (OK) | Threads: {len(verified.block01.threads)}"
    )
    if args.verbose:
        print(f"  Stats: {json.dumps(res.stats)}")
    for w in res.warnings:
        print(f"  WARNING: {w}", file=sys.stderr)
    return 0


def _cmd_batch(args: argparse.Namespace) -> int:
    in_dir = Path(args.input_dir)
    out_dir = Path(args.output_dir)
    if not in_dir.is_dir():
        print(f"Error: {in_dir} is not a directory.", file=sys.stderr)
        return 2

    files = sorted(in_dir.glob(args.pattern))
    if not files:
        print(f"No save files matching {args.pattern!r} found in {in_dir}.", file=sys.stderr)
        return 1

    out_dir.mkdir(parents=True, exist_ok=True)
    ok = 0
    failed = 0
    for f in files:
        dst = out_dir / f.name
        try:
            res = convert_save_file(
                f,
                dst,
                target=args.to,
                pc_version=args.pc_version,
                android_layout=args.android_version,
                add_ms_skip=not args.no_ms_skip,
            )
            verified = parse_save_file(dst)
            assert verified.checksum_valid
            print(
                f"[OK  ] {f.name:16s} ({res.source_platform:7s} -> {res.target_platform:7s}) "
                f"title={verified.block00.save_name!r:24s} {verified.file_size:7d} B  csum=0x{verified.checksum_stored:08X}"
            )
            for w in res.warnings:
                print(f"       WARNING: {w}", file=sys.stderr)
            ok += 1
        except (SaveFormatError, ConversionError) as exc:
            print(f"[SKIP] {f.name:16s} -> {exc}", file=sys.stderr)
            failed += 1

    print(f"\nDone: {ok} converted, {failed} skipped/failed. Output directory: {out_dir}")
    return 0 if failed == 0 else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="gtasa-convert",
        description="Bidirectional GTA: San Andreas save file converter (Classic PC <-> Android Mobile, non-Definitive).",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    # convert
    p_conv = sub.add_parser("convert", help="Convert a single save file (PC <-> Android).")
    p_conv.add_argument("input", help="Path to source GTASAsf*.b save file")
    p_conv.add_argument("output", help="Path to write converted GTASAsf*.b save file")
    p_conv.add_argument(
        "--to",
        choices=["auto", "android", "pc"],
        default="auto",
        help="Target platform (default: auto-flip PC <-> Android)",
    )
    p_conv.add_argument(
        "--pc-version",
        choices=["1.0", "2.0"],
        default="1.0",
        help="Target classic PC script version when outputting PC saves (default: 1.0)",
    )
    p_conv.add_argument(
        "--android-version",
        choices=["2.10", "1.08"],
        default="2.10",
        help="Target Android object layout: 2.10 (Play Store v2.00/v2.10/v2.11, default) or 1.08 (legacy APK)",
    )
    p_conv.add_argument(
        "--no-ms-skip",
        action="store_true",
        help="Do not spawn Android's idle ms_skip thread when converting PC -> Android",
    )
    p_conv.add_argument("-v", "--verbose", action="store_true", help="Print detailed conversion statistics")
    p_conv.set_defaults(func=_cmd_convert)

    # batch
    p_batch = sub.add_parser("batch", help="Convert all GTASAsf*.b saves in a directory.")
    p_batch.add_argument("input_dir", help="Directory containing source GTASAsf*.b files")
    p_batch.add_argument("output_dir", help="Directory to write converted save files")
    p_batch.add_argument("--pattern", default="GTASAsf*.b", help="Glob pattern (default: GTASAsf*.b)")
    p_batch.add_argument("--to", choices=["auto", "android", "pc"], default="auto")
    p_batch.add_argument("--pc-version", choices=["1.0", "2.0"], default="1.0")
    p_batch.add_argument("--android-version", choices=["2.10", "1.08"], default="2.10")
    p_batch.add_argument("--no-ms-skip", action="store_true")
    p_batch.set_defaults(func=_cmd_batch)

    # inspect
    p_insp = sub.add_parser("inspect", help="Inspect a PC or Android save file in detail.")
    p_insp.add_argument("file", help="Path to GTASAsf*.b file")
    p_insp.add_argument("--json", action="store_true", help="Emit JSON output")
    p_insp.set_defaults(func=lambda a: _format_inspect(Path(a.file), as_json=a.json))

    # verify
    p_ver = sub.add_parser("verify", help="Validate structure and checksum of one or more save files.")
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
