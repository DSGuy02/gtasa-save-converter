#!/usr/bin/env python3
"""
Reproducible mapping table generator for gtasa-save-converter.

Generates `gtasa_save_converter/data/mappings.json` (and optional DE METADATA blobs
`de_metadata_r41.bin` / `de_metadata_r33.bin`) from vanilla game assets:
  - PC v1.0 main.scm (3,079,599 B, varSpace=43808, mainSize=0x2F662)
  - PC v2.0 main.scm (3,079,744 B, varSpace=43808, mainSize=0x2F64D)
  - PC script.img (79 streamed scripts)
  - Android Mobile mainV1.scm (3,169,778 B, varSpace=49212, mainSize=0x40065)
  - Android Mobile scriptv1.img (79 streamed scripts)
  - Sanny Builder opcode definitions (sa.json, sa_mobile.json)
  - american.gxt (for GXT mission key <-> English save title translation)
  - Reference Android save(s) for verifying Mobile-only startup globals & CPostEffects defaults
  - Optional `--de-assets` directory containing reference Definitive Edition saves
    (rev 41 + rev 33) to generate Definitive Edition global/IP mappings & METADATA blobs.
"""
from __future__ import annotations

import argparse
import bisect
import difflib
import json
import os
import struct
import zlib
from collections import Counter, defaultdict
from pathlib import Path


def load_opcodes(path: Path) -> dict[int, tuple[int, bool, set[int], str, list[int]]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    ops = {}
    for ext in data["extensions"]:
        if ext["name"] != "default":
            continue
        for cmd in ext["commands"]:
            oid = int(cmd["id"], 16)
            pm = cmd.get("input", []) + cmd.get("output", [])
            is_var = any(p.get("type") == "arguments" for p in pm)
            str128_idxs = {i for i, p in enumerate(pm) if p.get("type") == "string128"}
            label_idxs = [i for i, p in enumerate(pm) if p.get("type") == "label"]
            ops[oid] = (cmd["num_params"], is_var, str128_idxs, cmd["name"], label_idxs)
    return ops


def read_param(data: bytes, pos: int):
    t = data[pos]
    pos += 1
    if t == 0x00:
        return (0x00, None), pos
    if t == 0x01:
        return (0x01, struct.unpack_from("<i", data, pos)[0]), pos + 4
    if t in (0x02, 0x03, 0x0A, 0x0B, 0x10, 0x11):
        return (t, struct.unpack_from("<H", data, pos)[0]), pos + 2
    if t == 0x04:
        return (0x04, struct.unpack_from("<b", data, pos)[0]), pos + 1
    if t == 0x05:
        return (0x05, struct.unpack_from("<h", data, pos)[0]), pos + 2
    if t == 0x06:
        return (0x06, struct.unpack_from("<f", data, pos)[0]), pos + 4
    if t in (0x07, 0x08, 0x0C, 0x0D, 0x12, 0x13):
        return (t, struct.unpack_from("<HHBB", data, pos)), pos + 6
    if t == 0x09:
        return (0x09, data[pos : pos + 8].split(b"\x00")[0].decode("latin1")), pos + 8
    if t == 0x0E:
        slen = data[pos]
        return (0x0E, data[pos + 1 : pos + 1 + slen].decode("latin1")), pos + 1 + slen
    if t == 0x0F:
        return (0x0F, data[pos : pos + 16].split(b"\x00")[0].decode("latin1")), pos + 16
    raise ValueError(f"Unknown param type 0x{t:02x} at 0x{pos - 1:x}")


def disasm_range(data: bytes, start: int, end: int, ops: dict) -> list:
    pos = start
    insts = []
    while pos < end:
        off = pos
        raw_op = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        op = raw_op & 0x7FFF
        n_params, is_var, str128_idxs, name, label_idxs = ops[op]
        params = []
        if is_var:
            while True:
                p, pos = read_param(data, pos)
                if p[0] == 0x00:
                    break
                params.append(p)
        else:
            for pi in range(n_params):
                if pi in str128_idxs:
                    params.append(("str128", data[pos : pos + 128].split(b"\x00")[0].decode("latin1")))
                    pos += 128
                else:
                    p, pos = read_param(data, pos)
                    params.append(p)
        insts.append((off, raw_op, op, name, params, label_idxs))
    assert pos == end, f"Disassembly overrun: {pos} != {end}"
    return insts


def parse_scm(path: Path):
    data = path.read_bytes()
    pos = 0
    segs = []
    while data[pos : pos + 3] == b"\x02\x00\x01":
        nxt = struct.unpack_from("<I", data, pos + 3)[0]
        segs.append((pos, nxt))
        pos = nxt
    vs = segs[0][1]
    main_sz, largest_mis, n_mis, n_excl, max_loc = struct.unpack_from("<IIHHI", data, segs[2][0] + 8)
    mis_offs = list(struct.unpack_from(f"<{n_mis}I", data, segs[2][0] + 24))
    n_ext = struct.unpack_from("<I", data, segs[3][0] + 12)[0]
    ext_meta = []
    ep = segs[3][0] + 16
    for _ in range(n_ext):
        nm = data[ep : ep + 20].split(b"\x00")[0].decode("latin1")
        off, sz = struct.unpack_from("<II", data, ep + 20)
        ext_meta.append((nm, off, sz))
        ep += 28
    return data, vs, pos, main_sz, mis_offs, ext_meta


def read_script_img(img_path: Path, ext_meta: list) -> dict[str, bytes]:
    img = img_path.read_bytes()
    assert img[:4] == b"VER2"
    cnt = struct.unpack_from("<I", img, 4)[0]
    entries = {}
    for i in range(cnt):
        sec_off, sec_sz = struct.unpack_from("<IH", img, 8 + i * 32)
        nm = img[8 + i * 32 + 8 : 8 + i * 32 + 32].split(b"\x00")[0].decode("latin1").lower()
        entries[nm] = img[sec_off * 2048 : (sec_off + sec_sz) * 2048]
    out = {}
    for nm, _, exact_sz in ext_meta:
        if nm.lower() == "aaa":
            continue
        key = nm.lower() + ".scm"
        if key in entries:
            out[nm.lower()] = entries[key][:exact_sz]
        elif nm.lower() in entries:
            out[nm.lower()] = entries[nm.lower()][:exact_sz]
    return out


def norm_inst(inst, g_map: dict[int, int] | None = None, is_pc: bool = True):
    off, raw_op, op, name, params, label_idxs = inst
    n_p = []
    for i, (t, v) in enumerate(params):
        if i in label_idxs or (op == 0x004F and i == 0):
            n_p.append("LBL")
        elif t in (0x02, 0x0A, 0x10):
            if g_map is not None:
                mapped = g_map.get(v, v) if is_pc else v
                n_p.append(("G", t, mapped))
            else:
                n_p.append(("G", t))
        elif t in (0x07, 0x0C, 0x12):
            base, idx, cnt, flags = v
            if g_map is not None:
                mbase = g_map.get(base, base) if is_pc else base
                n_p.append(("GA", t, mbase, cnt, flags))
            else:
                n_p.append(("GA", t, cnt, flags))
        elif t == 0x06:
            n_p.append(("F", round(v, 3)))
        elif t in (0x09, 0x0E, 0x0F):
            n_p.append(("S", v.upper()))
        elif t == "str128":
            n_p.append(("S128", v.upper()))
        else:
            n_p.append((t, v))
    return (raw_op, tuple(n_p))


def record_global_votes(pa, ma, g_votes: dict[int, Counter]):
    for (pt, pv), (mt, mv) in zip(pa[4], ma[4]):
        if pt == mt and pt in (0x02, 0x0A, 0x10):
            n_cells = 1 if pt == 0x02 else (2 if pt == 0x0A else 4)
            for c in range(n_cells):
                g_votes[pv + c * 4][mv + c * 4] += 1
        elif pt == mt and pt in (0x07, 0x0C, 0x12):
            pbase, pidx, pcnt, pflags = pv
            mbase, midx, mcnt, mflags = mv
            if pcnt == mcnt:
                stride = 4 if pt == 0x07 else (8 if pt == 0x0C else 16)
                for elem in range(pcnt):
                    for c in range(stride // 4):
                        g_votes[pbase + elem * stride + c * 4][mbase + elem * stride + c * 4] += 1
            if (pflags & 0x80) and (mflags & 0x80):
                g_votes[pidx][midx] += 1


def clean_global_map(g_votes: dict[int, Counter], pc_vs: int, mob_vs: int) -> list[list[int]]:
    """Build a strictly monotonic, 1-to-1 injective piecewise segment list [pc_start, pc_end, delta]."""
    raw = {}
    for k, cnts in g_votes.items():
        if k < 8 or k >= pc_vs or k % 4 != 0:
            continue
        best_m, _ = cnts.most_common(1)[0]
        if 8 <= best_m < mob_vs and best_m % 4 == 0:
            raw[k] = best_m

    # Group into runs of equal delta
    def to_runs(mapping: dict[int, int]):
        runs = []
        for k in sorted(mapping):
            d = mapping[k] - k
            if not runs or d != runs[-1][2]:
                runs.append([k, k, d, 1])
            else:
                runs[-1][1] = k
                runs[-1][3] += 1
        return runs

    # Iteratively strip 1-2 var false outlier spikes (huge jumps or flanked by same delta)
    cleaned = dict(raw)
    for _ in range(3):
        runs = to_runs(cleaned)
        to_drop = set()
        to_fix = {}
        for idx, (st, en, dlt, cnt) in enumerate(runs):
            if cnt <= 2 and abs(dlt) > 6000:
                for k in range(st, en + 1, 4):
                    to_drop.add(k)
            elif 0 < idx < len(runs) - 1 and cnt <= 2 and runs[idx - 1][2] == runs[idx + 1][2]:
                target_d = runs[idx - 1][2]
                for k in range(st, en + 1, 4):
                    if k in cleaned:
                        to_fix[k] = k + target_d
        for k in to_drop:
            cleaned.pop(k, None)
        cleaned.update(to_fix)

    # Also enforce strict monotonicity: remove any 1-var run whose Mobile target collides with a large run
    # or violates monotonic ordering between surrounding runs of size >= 3.
    runs = to_runs(cleaned)
    major_runs = [r for r in runs if r[3] >= 3]
    for st, en, dlt, cnt in runs:
        if cnt < 3:
            # Find surrounding major runs
            prev_m = [r for r in major_runs if r[1] < st]
            next_m = [r for r in major_runs if r[0] > en]
            lo_mob = (prev_m[-1][1] + prev_m[-1][2]) if prev_m else 4
            hi_mob = (next_m[0][0] + next_m[0][2]) if next_m else mob_vs
            for k in range(st, en + 1, 4):
                if k in cleaned:
                    mv = cleaned[k]
                    if not (lo_mob < mv < hi_mob):
                        cleaned.pop(k, None)

    # Interpolate gaps where left and right mapped neighbors share the exact same delta,
    # AND extend the final tail (0xab10..0xab1c -> 0xc02c..0xc038) which matches mob_vs - pc_vs = +5404.
    keys = sorted(cleaned)
    final_map = dict(cleaned)
    for off in range(8, pc_vs, 4):
        if off in final_map:
            continue
        idx = bisect.bisect_left(keys, off)
        left = keys[idx - 1] if idx > 0 else None
        right = keys[idx] if idx < len(keys) else None
        ld = (cleaned[left] - left) if left is not None else None
        rd = (cleaned[right] - right) if right is not None else None
        if ld is not None and ld == rd:
            final_map[off] = off + ld
        elif right is None and ld == (mob_vs - pc_vs):
            final_map[off] = off + ld

    # Verify strict 1-to-1 injectivity and strict monotonicity!
    prev_m = -1
    seen_m = set()
    for k in sorted(final_map):
        mv = final_map[k]
        assert mv > prev_m, f"Non-monotonic at PC 0x{k:x} -> MOB 0x{mv:x} (prev 0x{prev_m:x})"
        assert mv not in seen_m, f"Duplicate MOB target 0x{mv:x} at PC 0x{k:x}"
        assert 8 <= mv < mob_vs and mv % 4 == 0
        seen_m.add(mv)
        prev_m = mv

    # Pack into contiguous piecewise segments [pc_start, pc_end_inclusive, delta]
    segs = []
    for k in sorted(final_map):
        d = final_map[k] - k
        if segs and segs[-1][2] == d and segs[-1][1] + 4 == k:
            segs[-1][1] = k
        else:
            segs.append([k, k, d])
    return segs, final_map


def parse_gxt_main(gxt_path: Path) -> dict[int, str]:
    gxt = gxt_path.read_bytes()
    assert gxt[4:8] == b"TABL"
    tsize = struct.unpack_from("<I", gxt, 8)[0]
    main_off = None
    for i in range(0, tsize, 12):
        nm = gxt[12 + i : 12 + i + 8].split(b"\x00")[0].decode("latin1")
        if nm == "MAIN":
            main_off = struct.unpack_from("<I", gxt, 12 + i + 8)[0]
            break
    assert main_off is not None
    off = main_off
    if gxt[off : off + 4] != b"TKEY":
        off += 8
    assert gxt[off : off + 4] == b"TKEY"
    ksize = struct.unpack_from("<I", gxt, off + 4)[0]
    tkey_start = off + 8
    tdat_hdr = tkey_start + ksize
    assert gxt[tdat_hdr : tdat_hdr + 4] == b"TDAT"
    tdat_start = tdat_hdr + 8
    out = {}
    for i in range(0, ksize, 8):
        doff, crc = struct.unpack_from("<II", gxt, tkey_start + i)
        end = gxt.find(b"\x00", tdat_start + doff)
        out[crc] = gxt[tdat_start + doff : end].decode("latin1")
    return out


def gxt_crc(key: str) -> int:
    return zlib.crc32(key.upper().encode("ascii")) ^ 0xFFFFFFFF


def extract_mission_gxt_titles(
    pc_missions: list,
    mb_missions: list,
    pc_main: list,
    mb_main: list,
    streamed_seqs: list,
    gxt_path: Path,
):
    main_gxt = parse_gxt_main(gxt_path)
    keys = {"ITBEG", "INTRO_1"}
    # Collect every string passed to 0318 (REGISTER_MISSION_PASSED) — both literal and array-indexed (e.g. RACE00..RACE24)
    for seq in [pc_main, mb_main] + pc_missions + mb_missions + streamed_seqs:
        arr_bases = []
        for inst in seq:
            if inst[2] == 0x0318:  # REGISTER_MISSION_PASSED
                t, v = inst[4][0]
                if t in (0x09, 0x0E, 0x0F) and v:
                    keys.add(v.upper())
                elif t == 0x0D:  # local string8 array (base, idx, cnt, flags)
                    arr_bases.append((v[0], v[2], 2))
                elif t == 0x0C:  # global string8 array
                    arr_bases.append((v[0], v[2], 8))
        if arr_bases:
            for base, cnt, stride in arr_bases:
                valid_slots = {base + k * stride for k in range(cnt)}
                for inst in seq:
                    if inst[2] in (0x05A9, 0x05AA) and inst[4][0][1] in valid_slots:
                        st, sv = inst[4][1]
                        if st in (0x09, 0x0E, 0x0F) and sv:
                            keys.add(sv.upper())
    key_to_title = {}
    for k in sorted(keys):
        title = main_gxt.get(gxt_crc(k))
        if title:
            key_to_title[k] = title
    return key_to_title


def build_clean_post_effects_default(ref_android_path: Path) -> bytes:
    """Extract official CPostEffects defaults from reference Android save with all 38 stack-padding bytes zeroed."""
    d = ref_android_path.read_bytes()
    bs, idx = [], 0
    while True:
        p = d.find(b"BLOCK", idx)
        if p == -1:
            break
        bs.append(p)
        idx = p + 5
    raw = bytearray(d[bs[28] + 5 + 4 : bs[28] + 5 + 4 + 348])
    # Zero all 38 uninitialized stack-padding bytes documented in CPostEffects.md / PostEffects.h
    pad_ranges = [
        (8, 12),    # m_extraMultiplier (unwritten)
        (43, 44),   # pad after m_bSeamRemoverDebugMode
        (57, 60),   # pad after m_smokeyEnable
        (69, 72),   # pad after m_waterEnable
        (78, 80),   # pad after m_bHeatHazeMaskModeTest
        (137, 140), # pad after m_bDarknessFilter
        (166, 168), # pad after m_bSpeedFXUserFlagCurrentFrame
        (174, 176), # pad after m_bNightVision
        (197, 200), # pad after m_bInfraredVision
        (235, 236), # pad after m_bRadiosityStripCopyMode
        (273, 276), # pad after m_bGrainEnable
        (281, 284), # pad after m_bHilightEnable
        (297, 300), # pad after m_hilightMblur
        (325, 328), # pad after m_bWaterDepthDarkness
        (338, 340), # pad after m_bColorEnable
    ]
    for a, b in pad_ranges:
        for i in range(a, b):
            raw[i] = 0
    return bytes(raw)


# ---------------------------------------------------------------------------
# Definitive Edition (rev 33 & rev 41) mapping generation
# ---------------------------------------------------------------------------

_DE_SECTION_NAMES = [
    "SIMPLE_VARIABLES", "METADATA", "SCRIPTS", "POOLS", "GARAGES", "GAMELOGIC",
    "PATHS", "PICKUPS", "RESTART", "RADAR", "ZONES", "GANGS", "CARGENERATORS",
    "PLAYERINFO", "STATS", "SETPIECES", "STREAMING", "PEDTYPE", "TAGS", "IPLS",
    "SHOPPING", "GANGWARS", "STUNTJUMPS", "ENTRYEXIT", "RADIO", "USER_3DMARKERS",
    "POSTEFFECTS", "BRIEFS", "SEARCHLIGHTS",
]


def _extract_de_sections(raw: bytes) -> dict[str, bytes]:
    found = []
    pos = 0
    for name in _DE_SECTION_NAMES:
        tag = struct.pack("<I", len(name) + 1) + name.encode("ascii") + b"\x00"
        idx = raw.find(tag, pos)
        if idx >= 0:
            found.append((name, idx, idx + len(tag)))
            pos = idx + len(tag)
    return {
        nm: raw[st : (found[k + 1][1] if k + 1 < len(found) else len(raw))]
        for k, (nm, _, st) in enumerate(found)
    }


def _decode_de_metadata(meta_sec: bytes) -> str:
    plen = struct.unpack_from("<I", meta_sec, 0)[0]
    p = 4
    end = 4 + plen
    out = bytearray()
    while p < end:
        tag, chunk, _csum, usum = struct.unpack_from("<qqqq", meta_sec, p)
        assert tag == 0x9E2A83C1, f"Bad Unreal metadata tag 0x{tag:x}"
        n = (usum + chunk - 1) // chunk
        infos = [struct.unpack_from("<qq", meta_sec, p + 32 + 16 * i) for i in range(n)]
        p += 32 + 16 * n
        for cs, us in infos:
            blk = zlib.decompress(meta_sec[p : p + cs])
            assert len(blk) == us
            out.extend(blk)
            p += cs
    tlen = struct.unpack_from("<I", out, 0)[0]
    return bytes(out[4 : 4 + tlen]).decode("latin-1")


def _parse_de_metadata(text: str, total_space: int):
    globs = []
    labels: dict[str, int] = {}
    syncs: list[tuple[str, int]] = []
    sec = None
    for line in text.splitlines():
        if line.startswith("//Globalvariables"):
            sec = "G"
            continue
        if line.startswith("//EndGlobalvariables"):
            sec = None
            continue
        if line.startswith("//Labels"):
            sec = "L"
            continue
        if line.startswith("//EndLabels"):
            sec = None
            continue
        if line.startswith("//SyncPoints"):
            sec = "S"
            continue
        if line.startswith("//EndSyncPoints"):
            sec = None
            continue
        if not line or line.startswith("//"):
            continue
        parts = line.split(",")
        if sec == "G" and len(parts) >= 5:
            try:
                globs.append((parts[0], parts[1], int(parts[2]), int(parts[3]), int(parts[4])))
            except ValueError:
                pass
        elif sec == "L" and len(parts) == 3:
            try:
                labels[parts[0]] = int(parts[2])
            except ValueError:
                pass
        elif sec == "S" and len(parts) == 2:
            try:
                syncs.append((parts[0], int(parts[1])))
            except ValueError:
                pass
    globs.sort(key=lambda x: x[3])
    gout = []
    for j, (sc, nm, _cnt, idx, _u) in enumerate(globs):
        nxt = globs[j + 1][3] if j + 1 < len(globs) else (total_space - 8)
        gout.append((sc, nm, idx + 8, (nxt - idx) // 4))
    return gout, labels, syncs


def _pack_segments(mapping: dict[int, int]) -> list[list[int]]:
    prev_v = -1
    seen = set()
    segs: list[list[int]] = []
    for k in sorted(mapping):
        v = mapping[k]
        assert v > prev_v, f"Non-monotonic map at 0x{k:x} -> 0x{v:x} (prev 0x{prev_v:x})"
        assert v not in seen, f"Duplicate target 0x{v:x} at 0x{k:x}"
        seen.add(v)
        prev_v = v
        d = v - k
        if segs and segs[-1][2] == d and segs[-1][1] + 4 == k:
            segs[-1][1] = k
        else:
            segs.append([k, k, d])
    return segs


def generate_de_mappings(
    de_assets: Path,
    out_data_dir: Path,
    mb_main: list,
    mb_missions: list,
    mb_streamed: dict[str, list],
    mb_th: list,
    and_base_space: bytes,
    and_val_space: bytes,
    mobile_startup_globals: list[list[int]],
) -> dict:
    """Build verified DE rev 33 & rev 41 global/IP tables and emit verbatim METADATA blobs."""
    sf3_raw = (de_assets / "GTASAsf3.sav").read_bytes()
    sf4_raw = (de_assets / "GTASAsf4.sav").read_bytes()
    r41_raw = (de_assets / "clokyyyy" / "GTASA-revision41.sav").read_bytes()
    sf1_raw = (de_assets / "clokyyyy" / "GTASAsf1.sav").read_bytes()

    sf3 = _extract_de_sections(sf3_raw)
    sf4 = _extract_de_sections(sf4_raw)
    r41 = _extract_de_sections(r41_raw)
    sf1 = _extract_de_sections(sf1_raw)

    # Emit exact verbatim METADATA blobs (preserves official SHA-256 fingerprints!)
    out_data_dir.mkdir(parents=True, exist_ok=True)
    (out_data_dir / "de_metadata_r41.bin").write_bytes(sf3["METADATA"])
    (out_data_dir / "de_metadata_r33.bin").write_bytes(sf1["METADATA"])
    print(
        f"Wrote verbatim DE METADATA blobs: r41={len(sf3['METADATA']):,} B, r33={len(sf1['METADATA']):,} B"
    )

    vs41 = struct.unpack_from("<I", sf3["SCRIPTS"], 0)[0]
    vs33 = struct.unpack_from("<I", sf1["SCRIPTS"], 0)[0]
    assert vs41 == 49536 and vs33 == 49492

    g41, lbl41, sp41 = _parse_de_metadata(_decode_de_metadata(sf3["METADATA"]), vs41)
    g33, lbl33, _ = _parse_de_metadata(_decode_de_metadata(sf1["METADATA"]), vs33)

    # 1. Exact DE33 <-> DE41 global mapping directly from METADATA symbol names
    def _vmap(g):
        return {
            (sc, nm[12:] if nm.startswith("UNUSED_GVAR_") else nm): (off, nc)
            for sc, nm, off, nc in g
        }

    vm33, vm41 = _vmap(g33), _vmap(g41)
    map33_41: dict[int, int] = {}
    for key in sorted(set(vm33) & set(vm41), key=lambda k: vm33[k][0]):
        o33, c33 = vm33[key]
        o41, c41 = vm41[key]
        for i in range(min(c33, c41)):
            map33_41[o33 + 4 * i] = o41 + 4 * i
    segs_33_to_41 = _pack_segments(map33_41)
    print(f"Verified DE33 -> DE41 global map: {len(map33_41)} cells in {len(segs_33_to_41)} exact symbol segments")

    # 2. Whole-variable DP for Classic Android (49,212 B) -> DE33 (49,492 B)
    sf3_sp = sf3["SCRIPTS"][4 : 4 + vs41]
    sf4_sp = sf4["SCRIPTS"][4 : 4 + vs41]
    r41_sp = r41["SCRIPTS"][4 : 4 + vs41]
    sf1_sp = sf1["SCRIPTS"][4 : 4 + vs33]

    def _proj41(sp: bytes) -> bytes:
        out = bytearray(vs33)
        for o33, o41 in map33_41.items():
            out[o33 : o33 + 4] = sp[o41 : o41 + 4]
        return bytes(out)

    de_sps = [sf1_sp, _proj41(sf3_sp), _proj41(sf4_sp), _proj41(r41_sp)]

    mob_arrays: dict[int, tuple[int, int]] = {}
    mob_consts: dict[int, set[int]] = defaultdict(set)
    for seq in [mb_main] + mb_missions + list(mb_streamed.values()):
        for inst in seq:
            op, params = inst[2], inst[4]
            for t, v in params:
                if t in (0x07, 0x0C, 0x12):
                    base, _idx, cnt, _flags = v
                    stride = 1 if t == 0x07 else (2 if t == 0x0C else 4)
                    mob_arrays[base] = max(mob_arrays.get(base, (0, 0)), (cnt * stride, stride))
            if op in (0x0004, 0x0005) and len(params) == 2 and params[0][0] == 0x02:
                t, v = params[1]
                if t in (0x01, 0x04, 0x05):
                    mob_consts[params[0][1]].add(v)
                elif t == 0x06:
                    mob_consts[params[0][1]].add(struct.unpack("<i", struct.pack("<f", v))[0])

    n_mob = len(and_base_space) // 4
    n_de = vs33 // 4
    mob_v = [
        (
            struct.unpack_from("<i", and_base_space, c * 4)[0],
            struct.unpack_from("<i", and_val_space, c * 4)[0],
        )
        for c in range(n_mob)
    ]
    de_v = [tuple(struct.unpack_from("<i", sp, c * 4)[0] for sp in de_sps) for c in range(n_de)]

    def _cell_score(mc: int, dc: int) -> float:
        mb0, mb1 = mob_v[mc]
        dv = de_v[dc]
        s = 0.0
        # Only floats / ASCII strings / large timers (|v| >= 10000) get strong anchor weight;
        # small sequential integers (like car_gen handle IDs 50..300) get modest weight so
        # accidental +3 handle shifts between two saves cannot trigger spurious DEL/INS loops.
        is_distinct_0 = abs(mb0) >= 10_000
        is_distinct_1 = abs(mb1) >= 10_000
        if mb0 == dv[1]:
            s += 6.0 if is_distinct_0 else (1.5 if mb0 != 0 else 0.4)
        elif mb0 != 0 and mb0 in dv:
            s += 4.0 if is_distinct_0 else 1.0
        elif is_distinct_0 and all(abs(x) >= 10_000 for x in dv) and mb0 not in dv:
            s -= 3.0
        elif (mb0 == 0) != (dv[1] == 0):
            s -= 0.4
        if mb1 != 0 and mb1 in dv:
            s += 4.0 if is_distinct_1 else 0.8
        cs = mob_consts.get(mc * 4)
        if cs and any(x in cs and abs(x) >= 500 for x in dv):
            s += 5.0
        return s

    def _var_score(vt, d_cells: int) -> float:
        _sc, _nm, de_off, sz = vt
        dc0 = de_off // 4
        mc0 = dc0 - d_cells
        if mc0 < 2 or mc0 + sz > n_mob:
            return -1e9
        s = 0.0
        if sz > 1:
            arr = mob_arrays.get(mc0 * 4)
            if arr and arr[0] == sz:
                s += 25.0 + sz * 0.5
            elif arr and abs(arr[0] - sz) <= 2:
                s += 10.0
        for k in range(sz):
            s += _cell_score(mc0 + k, dc0 + k)
        return s

    d_min, d_max = 0, 74
    d_range = d_max - d_min + 1
    neg = -1e18
    dp = [neg] * d_range
    dp[0] = 0.0
    back = []
    for vt in g33:
        _sc, _nm, de_off, sz = vt
        ndp = [neg] * d_range
        nback = [None] * d_range
        for d in range(d_min, d_max + 1):
            prev = dp[d - d_min]
            if prev <= neg / 2:
                continue
            ms = _var_score(vt, d)
            if ms > -1e8 and prev + ms > ndp[d - d_min]:
                ndp[d - d_min] = prev + ms
                nback[d - d_min] = (d, "M")
            if d + sz <= d_max:
                dc0 = de_off // 4
                all_zero = all(x == 0 for k in range(sz) for x in de_v[dc0 + k])
                cand = prev + (-1.5 if all_zero else -3.0)
                if cand > ndp[d + sz - d_min]:
                    ndp[d + sz - d_min] = cand
                    nback[d + sz - d_min] = (d, "INS")
            # Strong deletion penalty (-80/cell) prevents spurious handle-ID shifts while
            # faithfully capturing the genuine -8B ROULETTE->BLACKJ deletion (40+ float anchors).
            for k in (1, 2):
                if d - k >= d_min:
                    ms3 = _var_score(vt, d - k)
                    if ms3 > -1e8:
                        cand = prev + ms3 - 80.0 * k
                        if cand > ndp[d - k - d_min]:
                            ndp[d - k - d_min] = cand
                            nback[d - k - d_min] = (d, f"DEL{k}")
        dp = ndp
        back.append(nback)

    d = 70  # (49492 - 49212) // 4
    acts = []
    for i in range(len(g33) - 1, -1, -1):
        pd, act = back[i][d - d_min]
        acts.append((g33[i], pd, d, act))
        d = pd
    acts.reverse()

    mob_to_de33: dict[int, int] = {}
    for (_sc, _nm, de_off, sz), _pd, nd, act in acts:
        if act == "M" or act.startswith("DEL"):
            for k in range(sz):
                mob_to_de33[((de_off // 4) - nd + k) * 4] = de_off + k * 4

    # Sanity-check key landmarks!
    assert mob_to_de33[0x0660] == 0x0668  # ONMISSION
    assert mob_to_de33[0x01AC] == 0x01B4  # ONE_SIXTEENTH
    assert mob_to_de33[0x2CE4] == 0x2D40  # INITIAL.DONE_AMBULANCE_PROGRESS
    assert mob_to_de33[0x2CE8] == 0x2D44  # INITIAL.DONE_COPCAR_PROGRESS
    assert mob_to_de33[0x2D58] == 0x2DB4  # INITIAL.RETURNED_OYSTERS_FLAG

    segs_mob_to_de33 = _pack_segments(mob_to_de33)
    mob_to_de41 = {mo: map33_41[d33] for mo, d33 in mob_to_de33.items() if d33 in map33_41}
    segs_mob_to_de41 = _pack_segments(mob_to_de41)
    print(
        f"Verified Android -> DE33 global map: {len(mob_to_de33)} cells in {len(segs_mob_to_de33)} segments; "
        f"Android -> DE41: {len(mob_to_de41)} cells in {len(segs_mob_to_de41)} segments"
    )

    # DE-updated static ms_skip strings (12 updated mission strings in 0x2834..0x28bc)
    de41_ms_skip_overrides = []
    de33_ms_skip_overrides = []
    for off, val in mobile_startup_globals:
        d33 = mob_to_de33.get(off)
        d41 = mob_to_de41.get(off)
        if d41 is not None:
            v41 = struct.unpack_from("<i", sf3_sp, d41)[0]
            if v41 != val:
                de41_ms_skip_overrides.append([d41, v41])
        if d33 is not None:
            v33 = struct.unpack_from("<i", sf1_sp, d33)[0]
            if v33 != val:
                de33_ms_skip_overrides.append([d33, v33])

    # 3. MAIN IP alignment: Classic Android <-> DE41 (via //SyncPoints) and DE41 <-> DE33 (via //Labels)
    main_sz_41 = struct.unpack_from("<I", sf3["SCRIPTS"], 4 + vs41 + 2290)[0]
    main_sz_33 = struct.unpack_from("<I", sf1["SCRIPTS"], 4 + vs33 + 2290)[0]
    assert main_sz_41 == 265302 and main_sz_33 == 264906

    shared_lbl = sorted(
        [(lbl33[k], lbl41[k]) for k in set(lbl33) & set(lbl41) if lbl33[k] < main_sz_33 and lbl41[k] < main_sz_41]
    )
    # Compact label anchors to only points where delta changes (100% lossless piecewise step function!)
    de33_to_de41_lbl_anchors: list[list[int]] = []
    for a33, a41 in shared_lbl:
        dlt = a41 - a33
        if not de33_to_de41_lbl_anchors or (de33_to_de41_lbl_anchors[-1][1] - de33_to_de41_lbl_anchors[-1][0]) != dlt:
            de33_to_de41_lbl_anchors.append([a33, a41])

    lbl41_addrs = [x[1] for x in shared_lbl]

    def _map_41_to_33(ip41: int) -> int:
        pos = bisect.bisect_right(lbl41_addrs, ip41) - 1
        if pos < 0:
            return ip41
        a33, a41 = shared_lbl[pos]
        return ip41 + (a33 - a41)

    sp41_main = sorted(addr for _, addr in sp41 if addr < main_sz_41)
    mob_syncs = sorted(
        {
            mb_main[i + 1][0]
            for i, inst in enumerate(mb_main)
            if inst[2] in (0x0001, 0x0050, 0x03A4) and i + 1 < len(mb_main)
        }
    )
    mob_gaps = [mob_syncs[i + 1] - mob_syncs[i] for i in range(len(mob_syncs) - 1)]
    de_gaps = [sp41_main[i + 1] - sp41_main[i] for i in range(len(sp41_main) - 1)]
    sm_sp = difflib.SequenceMatcher(None, mob_gaps, de_gaps, autojunk=False)
    ip_mob_to_de41: dict[int, int] = {}
    for tag, i1, i2, j1, j2 in sm_sp.get_opcodes():
        if tag == "equal":
            for k in range(i2 - i1 + 1):
                ip_mob_to_de41[mob_syncs[i1 + k]] = sp41_main[j1 + k]

    # Explicit verified `main` thread idle WAIT pair (platform-specific main loop wait)
    ip_mob_to_de41[0x106AD] = 0x1083D

    # Verify all 89 vanilla Android threads have exact DE41 & DE33 idle IPs!
    de41_thread_idle: dict[str, int] = {}
    de33_thread_idle: dict[str, int] = {}
    for k, (idx, nm) in enumerate(mb_th):
        end_i = mb_th[k + 1][0] if k + 1 < len(mb_th) else len(mb_main)
        for j in range(idx, end_i - 1):
            if mb_main[j][2] == 0x0001:
                mip = mb_main[j + 1][0]
                dip41 = ip_mob_to_de41[mip]
                de41_thread_idle[nm] = dip41
                de33_thread_idle[nm] = _map_41_to_33(dip41)
                break
    de41_thread_idle["main"] = 0x1083D
    de33_thread_idle["main"] = 0x107E1

    ip_mob_to_de33 = {mo: _map_41_to_33(d41) for mo, d41 in ip_mob_to_de41.items()}
    ip_mob_to_de33[0x106AD] = 0x107E1

    print(
        f"Verified MAIN IP sync maps: mob<->de41={len(ip_mob_to_de41)} exact pts, "
        f"mob<->de33={len(ip_mob_to_de33)} exact pts, "
        f"de33<->de41 label anchors={len(de33_to_de41_lbl_anchors)} (all {len(de41_thread_idle)} threads mapped)"
    )

    # Extract clean DE POSTEFFECTS default (from sf4 with uninitialized padding bytes zeroed)
    pe_de = bytearray(sf4["POSTEFFECTS"][4 : 4 + 348])
    for a, b in [
        (8, 12), (43, 44), (57, 60), (69, 72), (78, 80), (137, 140),
        (166, 168), (174, 176), (197, 200), (235, 236), (273, 276),
        (281, 284), (297, 300), (325, 328), (338, 340),
    ]:
        for i in range(a, b):
            pe_de[i] = 0

    return {
        "de_scm_headers": {
            "41": {
                "revision": 41,
                "version_id": 0x53A7E418,
                "seal_variant": "inverted",
                "has_searchlights": True,
                "var_space_size": vs41,
                "script_space_header_hex": sf3_sp[:8].hex(),
                "on_mission_flag_offset": 1640,
                "main_script_size": main_sz_41,
                "largest_mission_size": 68915,
                "mission_count": 151,
                "exclusive_mission_count": 0,
                "max_mission_locals": 975,
                "gametime_global_offset": 0x18B8,
                "ms_skip_idle_ip": 0x3559D,
            },
            "33": {
                "revision": 33,
                "version_id": 0xF2E813F3,
                "seal_variant": "plain",
                "has_searchlights": False,
                "var_space_size": vs33,
                "script_space_header_hex": sf1_sp[:8].hex(),
                "on_mission_flag_offset": 1640,
                "main_script_size": main_sz_33,
                "largest_mission_size": 68675,
                "mission_count": 151,
                "exclusive_mission_count": 0,
                "max_mission_locals": 975,
                "gametime_global_offset": 0x18B4,
                "ms_skip_idle_ip": 0x35411,
            },
        },
        "global_mob_to_de33_segments": segs_mob_to_de33,
        "global_de33_to_de41_segments": segs_33_to_41,
        "global_mob_to_de41_segments": segs_mob_to_de41,
        "de41_ms_skip_overrides": de41_ms_skip_overrides,
        "de33_ms_skip_overrides": de33_ms_skip_overrides,
        "ip_mob_to_de41_pairs": [[k, ip_mob_to_de41[k]] for k in sorted(ip_mob_to_de41)],
        "ip_mob_to_de33_pairs": [[k, ip_mob_to_de33[k]] for k in sorted(ip_mob_to_de33)],
        "ip_de33_to_de41_label_anchors": de33_to_de41_lbl_anchors,
        "de41_thread_idle_ip": de41_thread_idle,
        "de33_thread_idle_ip": de33_thread_idle,
        "de_defaults": {
            "ped_tail56_hex": (
                "38000000ffffffff" + "00" * 24 + "1200fc10" + "00" * 20
            ),
            "obj_tail36_hex": "ffffffffffffffff" + "00" * 24 + "00007a44",
            "pools_gap22_hex": "000000000000000000e5000000000200000000000000",
            "gangwars_tail28_hex": "00" * 28,
            "radar_tail2_hex": "0100",
            "simple_prefs_15_hex": "010000006464010201000001010101",
            "post_effects_default_hex": bytes(pe_de).hex(),
        },
    }


def main():
    project_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--scratch",
        type=Path,
        default=Path(os.environ.get("GTASA_ASSETS_DIR", "assets")),
        help="Directory containing vanilla SCM, opcode JSON, GXT, and sample save assets",
    )
    parser.add_argument(
        "--de-assets",
        type=Path,
        default=Path(os.environ.get("GTASA_DE_ASSETS_DIR", "")) if os.environ.get("GTASA_DE_ASSETS_DIR") else None,
        help="Optional directory containing reference DE rev 41 & rev 33 saves (GTASAsf3.sav, GTASAsf4.sav, clokyyyy/*)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=project_root / "gtasa_save_converter" / "data" / "mappings.json",
        help="Output path for generated mappings.json",
    )
    args = parser.parse_args()
    scratch = args.scratch

    pc_ops = load_opcodes(scratch / "opcodes/sa.json")
    mob_ops = load_opcodes(scratch / "opcodes/sa_mobile.json")

    pc_d, pc_vs, pc_start, pc_msz, pc_mofs, pc_exts = parse_scm(scratch / "scm/pc_old_main.scm")
    mb_d, mb_vs, mb_start, mb_msz, mb_mofs, mb_exts = parse_scm(scratch / "scm/mob_orizon_mainV1.scm")

    pc_main = disasm_range(pc_d, pc_start, pc_msz, pc_ops)
    mb_main = disasm_range(mb_d, mb_start, mb_msz, mob_ops)
    pc_missions = [
        disasm_range(pc_d, pc_mofs[i], pc_mofs[i + 1] if i + 1 < len(pc_mofs) else len(pc_d), pc_ops)
        for i in range(len(pc_mofs))
    ]
    mb_missions = [
        disasm_range(mb_d, mb_mofs[i], mb_mofs[i + 1] if i + 1 < len(mb_mofs) else len(mb_d), mob_ops)
        for i in range(len(mb_mofs))
    ]
    pc_img = read_script_img(scratch / "scm/pc_script.img", pc_exts)
    mb_img = read_script_img(scratch / "scm/mob_scriptv1.img", mb_exts)
    pc_streamed = {nm: disasm_range(pc_img[nm], 0, len(pc_img[nm]), pc_ops) for nm in sorted(set(pc_img) & set(mb_img))}
    mb_streamed = {nm: disasm_range(mb_img[nm], 0, len(mb_img[nm]), mob_ops) for nm in sorted(set(pc_img) & set(mb_img))}

    # Pass 1: Collect global variable votes across MAIN + 135 missions + 78 streamed scripts
    g_votes: dict[int, Counter] = defaultdict(Counter)
    pc_th = [(i, x[4][0][1].lower()) for i, x in enumerate(pc_main) if x[2] == 0x03A4]
    mb_th = [(i, x[4][0][1].lower()) for i, x in enumerate(mb_main) if x[2] == 0x03A4]
    sm_th = difflib.SequenceMatcher(None, [n for _, n in pc_th], [n for _, n in mb_th], autojunk=False)
    anchors = [(0, 0)]
    for tag, i1, i2, j1, j2 in sm_th.get_opcodes():
        if tag == "equal":
            for k in range(i2 - i1):
                anchors.append((pc_th[i1 + k][0], mb_th[j1 + k][0]))
    anchors.append((len(pc_main), len(mb_main)))

    pc_n1 = [norm_inst(x) for x in pc_main]
    mb_n1 = [norm_inst(x) for x in mb_main]
    for a_idx in range(len(anchors) - 1):
        pi0, mi0 = anchors[a_idx]
        pi1, mi1 = anchors[a_idx + 1]
        sm = difflib.SequenceMatcher(None, pc_n1[pi0:pi1], mb_n1[mi0:mi1], autojunk=False)
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag == "equal" and (i2 - i1) >= 2:
                for k in range(i2 - i1):
                    record_global_votes(pc_main[pi0 + i1 + k], mb_main[mi0 + j1 + k], g_votes)

    for i in range(len(pc_missions)):
        sm = difflib.SequenceMatcher(
            None, [norm_inst(x) for x in pc_missions[i]], [norm_inst(x) for x in mb_missions[i]], autojunk=False
        )
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag == "equal" and (i2 - i1) >= 3:
                for k in range(i2 - i1):
                    record_global_votes(pc_missions[i][i1 + k], mb_missions[i][j1 + k], g_votes)

    for nm in sorted(pc_streamed):
        sm = difflib.SequenceMatcher(
            None, [norm_inst(x) for x in pc_streamed[nm]], [norm_inst(x) for x in mb_streamed[nm]], autojunk=False
        )
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag == "equal" and (i2 - i1) >= 2:
                for k in range(i2 - i1):
                    record_global_votes(pc_streamed[nm][i1 + k], mb_streamed[nm][j1 + k], g_votes)

    global_segments, g_map = clean_global_map(g_votes, pc_vs, mb_vs)
    print(f"Verified global map: {len(g_map)} PC cells in {len(global_segments)} contiguous segments (100% injective & monotonic)")

    # Pass 2: Align MAIN instructions using verified g_map -> exact IP translation!
    pc_n2 = [norm_inst(x, g_map, is_pc=True) for x in pc_main]
    mb_n2 = [norm_inst(x, g_map, is_pc=False) for x in mb_main]
    ip_pc2mb: dict[int, int] = {}
    ip_mb2pc: dict[int, int] = {}

    for a_idx in range(len(anchors) - 1):
        pi0, mi0 = anchors[a_idx]
        pi1, mi1 = anchors[a_idx + 1]
        sm = difflib.SequenceMatcher(None, pc_n2[pi0:pi1], mb_n2[mi0:mi1], autojunk=False)
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag == "equal":
                for k in range(i2 - i1):
                    po = pc_main[pi0 + i1 + k][0]
                    mo = mb_main[mi0 + j1 + k][0]
                    ip_pc2mb[po] = mo
                    ip_mb2pc[mo] = po
            elif tag == "replace":
                # Also map matching WAIT-successor boundaries inside replace chunks (e.g., help touch prompts)!
                p_waits = [
                    pc_main[pi0 + i1 + k + 1][0]
                    for k in range(i2 - i1)
                    if pc_main[pi0 + i1 + k][2] == 0x0001 and pi0 + i1 + k + 1 < len(pc_main)
                ]
                m_waits = [
                    mb_main[mi0 + j1 + k + 1][0]
                    for k in range(j2 - j1)
                    if mb_main[mi0 + j1 + k][2] == 0x0001 and mi0 + j1 + k + 1 < len(mb_main)
                ]
                if len(p_waits) == len(m_waits) and p_waits:
                    for po, mo in zip(p_waits, m_waits):
                        ip_pc2mb.setdefault(po, mo)
                        ip_mb2pc.setdefault(mo, po)

    # Add thread idle-loop fallback map (every shared thread's primary WAIT successor in MAIN)
    pc_thread_idle: dict[str, int] = {}
    mb_thread_idle: dict[str, int] = {}
    for k, (idx, nm) in enumerate(pc_th):
        end_i = pc_th[k + 1][0] if k + 1 < len(pc_th) else len(pc_main)
        for j in range(idx, end_i - 1):
            if pc_main[j][2] == 0x0001:
                pc_thread_idle[nm] = pc_main[j + 1][0]
                break
    for k, (idx, nm) in enumerate(mb_th):
        end_i = mb_th[k + 1][0] if k + 1 < len(mb_th) else len(mb_main)
        for j in range(idx, end_i - 1):
            if mb_main[j][2] == 0x0001:
                mb_thread_idle[nm] = mb_main[j + 1][0]
                break

    # Check WAIT coverage now!
    pc_waits_all = [pc_main[i + 1][0] for i in range(len(pc_main) - 1) if pc_main[i][2] == 0x0001]
    mb_waits_all = [mb_main[i + 1][0] for i in range(len(mb_main) - 1) if mb_main[i][2] == 0x0001]
    print(f"MAIN IP map: {len(ip_pc2mb)} PC->MOB pairs, {len(ip_mb2pc)} MOB->PC pairs")
    print(f"WAIT-successor coverage: PC->MOB {sum(1 for x in pc_waits_all if x in ip_pc2mb)}/{len(pc_waits_all)}, "
          f"MOB->PC {sum(1 for x in mb_waits_all if x in ip_mb2pc)}/{len(mb_waits_all)}")

    # Compact IP maps into sorted [src_off, dst_off] (or piecewise delta runs? Wait: instruction offsets aren't fixed-stride,
    # so store exact pairs ONLY for all WAIT-successors, GOSUB-return points, thread starts, AND piecewise constant-delta
    # intervals [src_lo, src_hi, delta] covering ALL 15,600+ matched instructions!)
    # Check: if two matched PC instructions share the same delta and no unmatched PC instruction lies between them with a different mapping,
    # Wait: storing exact sorted (pc_off -> mob_off) for ALL ~15,600 pairs compresses neatly OR storing delta intervals:
    # Let's check interval count for ip_pc2mb!
    ip_pc2mb_runs = []
    for po in sorted(ip_pc2mb):
        mo = ip_pc2mb[po]
        d = mo - po
        # Can merge into previous interval if same delta (since we check exact membership only on valid instruction boundaries?
        # Even safer: keep exact table of ALL WAIT-successors + GOSUB-returns + thread starts, OR store delta-compressed exact offsets!)
        if ip_pc2mb_runs and ip_pc2mb_runs[-1][2] == d:
            ip_pc2mb_runs[-1][1] = po
        else:
            ip_pc2mb_runs.append([po, po, d])

    ip_mb2pc_runs = []
    for mo in sorted(ip_mb2pc):
        po = ip_mb2pc[mo]
        d = po - mo
        if ip_mb2pc_runs and ip_mb2pc_runs[-1][2] == d:
            ip_mb2pc_runs[-1][1] = mo
        else:
            ip_mb2pc_runs.append([mo, mo, d])

    # Verify ZERO error when looking up ANY of the 15,600+ exact aligned instructions via the interval table!
    def lookup_run(runs, x):
        lo, hi = 0, len(runs) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            s, e, d = runs[mid]
            if x < s:
                hi = mid - 1
            elif x > e:
                lo = mid + 1
            else:
                return x + d
        return None

    for po, mo in ip_pc2mb.items():
        assert lookup_run(ip_pc2mb_runs, po) == mo, f"IP run collision PC 0x{po:x}"
    for mo, po in ip_mb2pc.items():
        assert lookup_run(ip_mb2pc_runs, mo) == po, f"IP run collision MOB 0x{mo:x}"
    print(f"Compact IP interval tables: PC->MOB={len(ip_pc2mb_runs)} runs, MOB->PC={len(ip_mb2pc_runs)} runs (100% lossless!)")

    # Mobile-only startup globals in 0x1798..0x2cdc (verified identical between valid_android_save.b and base.b!)
    def get_b1_globals(path: Path) -> bytes:
        raw = path.read_bytes()
        if len(raw) == 195002 and raw[-2:] == b"\r\n":
            raw = raw[:-2]
        b1 = raw.find(b"BLOCK", 5) + 5
        vs = struct.unpack_from("<I", raw, b1)[0]
        return raw[b1 + 4 : b1 + 4 + vs]

    g_base = get_b1_globals(scratch / "savelab/savefiles/base.b")
    g_val = get_b1_globals(scratch / "samples/valid_android_save.b")
    mapped_mob = set(g_map.values())
    mobile_startup_globals = []
    for off in range(0x1798, 0x2CE0, 4):
        if off in mapped_mob or off == 0x1860:
            continue
        vb = struct.unpack_from("<i", g_base, off)[0]
        vv = struct.unpack_from("<i", g_val, off)[0]
        assert vb == vv, f"Expected static startup global at 0x{off:x}, got {vb} vs {vv}"
        if vb != 0:
            mobile_startup_globals.append([off, vb])
    print(f"Verified Mobile-only static startup globals in 0x1798..0x2cdc: {len(mobile_startup_globals)} non-zero cells")

    # Extract official mission GXT titles from american.gxt
    gxt_titles = extract_mission_gxt_titles(
        pc_missions,
        mb_missions,
        pc_main,
        mb_main,
        list(pc_streamed.values()) + list(mb_streamed.values()),
        scratch / "american.gxt",
    )
    print(f"Extracted {len(gxt_titles)} official GXT mission keys <-> titles from american.gxt")

    # Extract clean CPostEffects default payload (348 bytes, zeroed stack padding)
    post_effects_default = build_clean_post_effects_default(scratch / "savelab/savefiles/base.b")
    assert len(post_effects_default) == 348

    payload = {
        "schema_version": 2,
        "scm_headers": {
            "pc_v1": {
                "var_space_size": 43808,
                "script_space_header_hex": pc_d[:8].hex(),
                "on_mission_flag_offset": 1636,
                "main_script_size": 0x2F662,
                "largest_mission_size": 68439,
                "mission_count": 135,
                "exclusive_mission_count": 0,
                "max_mission_locals": 964,
            },
            "pc_v2": {
                "var_space_size": 43808,
                "script_space_header_hex": pc_d[:8].hex(),
                "on_mission_flag_offset": 1636,
                "main_script_size": 0x2F64D,
                "largest_mission_size": 68439,
                "mission_count": 135,
                "exclusive_mission_count": 0,
                "max_mission_locals": 964,
            },
            "android": {
                "var_space_size": 49212,
                "script_space_header_hex": mb_d[:8].hex(),
                "on_mission_flag_offset": 1632,
                "main_script_size": 0x40065,
                "largest_mission_size": 68400,
                "mission_count": 151,
                "exclusive_mission_count": 0,
                "max_mission_locals": 975,
            },
        },
        "pc_v1_to_v2_ip_shift": {"threshold": 0xE9BB, "delta": -21},
        "global_segments": global_segments,
        "mobile_startup_globals": mobile_startup_globals,
        "mobile_gametime_global_offset": 0x1860,
        "ip_pc1_to_mob_runs": ip_pc2mb_runs,
        "ip_mob_to_pc1_runs": ip_mb2pc_runs,
        "pc_thread_idle_ip": pc_thread_idle,
        "mob_thread_idle_ip": mb_thread_idle,
        "mobile_only_threads": ["ms_skip", "tplayer", "adbug"],
        "ms_skip_idle_ip": 0x34A9E,
        "thread_local_remaps": {
            # impexpm inserts 1 float local at index 4 (= 5.0f = 0x40a00000) on Mobile, shifting PC locals 4..31 -> Mobile 5..32
            "impexpm": {
                "pc_to_mob": [[i, i] for i in range(4)] + [[i, i + 1] for i in range(4, 32)],
                "mob_extra_defaults": [[4, 0x40A00000]],
            }
        },
        "gxt_key_to_title": gxt_titles,
        "post_effects_default_hex": post_effects_default.hex(),
    }

    if args.de_assets and args.de_assets.exists():
        de_data = generate_de_mappings(
            de_assets=args.de_assets,
            out_data_dir=args.out.parent,
            mb_main=mb_main,
            mb_missions=mb_missions,
            mb_streamed=mb_streamed,
            mb_th=mb_th,
            and_base_space=g_base,
            and_val_space=g_val,
            mobile_startup_globals=mobile_startup_globals,
        )
        payload.update(de_data)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
    print(f"Wrote {args.out} ({args.out.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
