#!/usr/bin/env python3
"""
Reproducible mapping table generator for gtasa-save-converter.

Generates `gtasa_save_converter/data/mappings.json` from vanilla game assets:
  - PC v1.0 main.scm (3,079,599 B, varSpace=43808, mainSize=0x2F662)
  - PC v2.0 main.scm (3,079,744 B, varSpace=43808, mainSize=0x2F64D)
  - PC script.img (79 streamed scripts)
  - Android Mobile mainV1.scm (3,169,778 B, varSpace=49212, mainSize=0x40065)
  - Android Mobile scriptv1.img (79 streamed scripts)
  - Sanny Builder opcode definitions (sa.json, sa_mobile.json)
  - american.gxt (for GXT mission key <-> English save title translation)
  - Reference Android save(s) for verifying Mobile-only startup globals & CPostEffects defaults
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
        "schema_version": 1,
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

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
    print(f"Wrote {args.out} ({args.out.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
