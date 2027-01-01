"""Definitive Edition (DE) container helpers: MD5 sealing, Unreal METADATA, FDateTime & symbol remapping."""
from __future__ import annotations

import bisect
import datetime
import functools
import hashlib
import struct
import zlib
from dataclasses import dataclass
from pathlib import Path

from .constants import (
    DE_MAGIC,
    DE_OPTIONAL_TAIL_SECTIONS,
    DE_REQUIRED_SECTIONS,
    DE_REVISION_33,
    DE_REVISION_41,
    DE_SEAL_LENGTH,
    DE_SEAL_OFFSET,
    DE_SEAL_PREFIX_LEN,
    FDATETIME_UNIX_EPOCH_TICKS,
    UE_COMPRESSION_CHUNK_SIZE,
    UE_PACKAGE_FILE_TAG,
)
from .models import SealVariant


class DeContainerError(ValueError):
    """Raised when a Definitive Edition container, seal, or METADATA block is invalid."""


# ---------------------------------------------------------------------------
# MD5 integrity seal (offset 0x08..0x17)
# ---------------------------------------------------------------------------

def compute_de_digest(data: bytes | bytearray | memoryview) -> bytes:
    """Compute the raw MD5 digest over zeros(24) || data[24:]."""
    if len(data) < DE_SEAL_PREFIX_LEN:
        raise DeContainerError(
            f"Definitive Edition save too small for seal ({len(data)} bytes < {DE_SEAL_PREFIX_LEN})."
        )
    h = hashlib.md5()
    h.update(b"\x00" * DE_SEAL_PREFIX_LEN)
    h.update(memoryview(data)[DE_SEAL_PREFIX_LEN:])
    return h.digest()


def compute_de_seal(data: bytes | bytearray | memoryview, variant: SealVariant) -> bytes:
    """Compute the 16-byte DE integrity seal ('plain' or bytewise-inverted 'inverted')."""
    digest = compute_de_digest(data)
    if variant == "inverted":
        return bytes(b ^ 0xFF for b in digest)
    return digest


def detect_de_seal(data: bytes | bytearray | memoryview) -> SealVariant | None:
    """Verify the stored 16-byte seal at offset 8 and return its variant, or None if invalid."""
    if len(data) < DE_SEAL_PREFIX_LEN:
        return None
    stored = bytes(memoryview(data)[DE_SEAL_OFFSET : DE_SEAL_OFFSET + DE_SEAL_LENGTH])
    digest = compute_de_digest(data)
    if stored == digest:
        return "plain"
    if stored == bytes(b ^ 0xFF for b in digest):
        return "inverted"
    return None


def default_seal_variant_for_revision(revision: int) -> SealVariant:
    """Return the retail seal variant for known GTA:SA DE revisions (41=inverted, 33=plain)."""
    return "inverted" if revision >= DE_REVISION_41 else "plain"


def apply_de_seal(buf: bytearray, variant: SealVariant) -> bytes:
    """Compute and write the 16-byte DE integrity seal into buf[8:24] in place."""
    seal = compute_de_seal(buf, variant)
    buf[DE_SEAL_OFFSET : DE_SEAL_OFFSET + DE_SEAL_LENGTH] = seal
    return seal


# ---------------------------------------------------------------------------
# Unreal FDateTime (100-ns ticks since 0001-01-01T00:00:00Z)
# ---------------------------------------------------------------------------

def fdatetime_to_datetime(ticks: int) -> datetime.datetime:
    """Convert Unreal FDateTime UTC ticks to a timezone-aware UTC datetime."""
    if ticks <= 0:
        return datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc)
    unix_us = (ticks - FDATETIME_UNIX_EPOCH_TICKS) // 10
    try:
        return datetime.datetime.fromtimestamp(unix_us / 1_000_000, tz=datetime.timezone.utc)
    except (OverflowError, OSError, ValueError):
        return datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc)


def datetime_to_fdatetime(dt: datetime.datetime | None) -> int:
    """Convert a Python datetime (naive treated as local, aware converted to UTC) to FDateTime ticks."""
    if dt is None:
        dt = datetime.datetime.now(datetime.timezone.utc)
    elif dt.tzinfo is None:
        dt = dt.astimezone(datetime.timezone.utc)
    else:
        dt = dt.astimezone(datetime.timezone.utc)
    return FDATETIME_UNIX_EPOCH_TICKS + int(round(dt.timestamp() * 10_000_000))


# ---------------------------------------------------------------------------
# Named section framing
# ---------------------------------------------------------------------------

def encode_section_tag(name: str) -> bytes:
    """Encode a GTA:SA DE section marker: u32(len(name)+1) + ASCII name + NUL."""
    raw = name.encode("ascii") + b"\x00"
    return struct.pack("<I", len(raw)) + raw


def locate_de_sections(data: bytes, start_offset: int) -> dict[str, tuple[int, int]]:
    """Locate all named DE sections sequentially from start_offset.

    Returns a dict mapping section_name -> (payload_start, payload_end).
    """
    found: list[tuple[str, int, int]] = []
    pos = start_offset

    for name in DE_REQUIRED_SECTIONS:
        tag = encode_section_tag(name)
        idx = data.find(tag, pos)
        if idx < 0:
            raise DeContainerError(f"Required Definitive Edition section {name!r} not found after 0x{pos:x}.")
        if not found and idx > start_offset + 16:
            raise DeContainerError(
                f"Expected first section {name!r} immediately after header (0x{start_offset:x}), found at 0x{idx:x}."
            )
        found.append((name, idx, idx + len(tag)))
        pos = idx + len(tag)

    for opt_name in DE_OPTIONAL_TAIL_SECTIONS:
        tag = encode_section_tag(opt_name)
        idx = data.find(tag, pos)
        if idx >= 0:
            found.append((opt_name, idx, idx + len(tag)))
            pos = idx + len(tag)

    sections: dict[str, tuple[int, int]] = {}
    for i, (name, _tag_off, payload_start) in enumerate(found):
        payload_end = found[i + 1][1] if i + 1 < len(found) else len(data)
        sections[name] = (payload_start, payload_end)
    return sections


# ---------------------------------------------------------------------------
# Unreal FArchive::SerializeCompressed METADATA block
# ---------------------------------------------------------------------------

_MAX_DECOMPRESSED_META = 64 * 1024 * 1024  # 64 MiB safety cap


def decompress_ue_metadata(meta_section: bytes) -> str:
    """Decompress a GTA:SA DE METADATA section (u32 payload_len + Unreal zlib records) -> Latin-1 text."""
    if len(meta_section) < 4:
        raise DeContainerError("METADATA section is truncated (< 4 bytes).")
    (declared_len,) = struct.unpack_from("<I", meta_section, 0)
    if declared_len == 0 or 4 + declared_len > len(meta_section):
        raise DeContainerError(
            f"METADATA declared length {declared_len} does not fit in section ({len(meta_section)} bytes)."
        )

    pos = 4
    end = 4 + declared_len
    out = bytearray()

    while pos < end:
        if pos + 32 > end:
            raise DeContainerError(f"Truncated Unreal compression record header at METADATA+0x{pos:x}.")
        tag, block_size, comp_total, uncomp_total = struct.unpack_from("<qqqq", meta_section, pos)
        if tag != UE_PACKAGE_FILE_TAG:
            raise DeContainerError(
                f"Expected Unreal PACKAGE_FILE_TAG 0x{UE_PACKAGE_FILE_TAG:08X} at METADATA+0x{pos:x}, got 0x{tag:X}."
            )
        if block_size <= 0 or comp_total < 0 or uncomp_total < 0 or uncomp_total > _MAX_DECOMPRESSED_META:
            raise DeContainerError(f"Implausible Unreal compression header sizes at METADATA+0x{pos:x}.")
        n_blocks = 0 if uncomp_total == 0 else (uncomp_total + block_size - 1) // block_size
        pos += 32
        if pos + n_blocks * 16 > end:
            raise DeContainerError(f"Truncated Unreal block table at METADATA+0x{pos:x}.")
        infos = [struct.unpack_from("<qq", meta_section, pos + 16 * i) for i in range(n_blocks)]
        pos += n_blocks * 16

        if sum(c for c, _ in infos) != comp_total or sum(u for _, u in infos) != uncomp_total:
            raise DeContainerError("Unreal compression block table sum mismatch.")
        if len(out) + uncomp_total > _MAX_DECOMPRESSED_META:
            raise DeContainerError("Decompressed METADATA exceeds 64 MiB safety limit.")

        for csize, usize in infos:
            if pos + csize > end:
                raise DeContainerError("Truncated compressed block inside METADATA.")
            try:
                chunk = zlib.decompress(meta_section[pos : pos + csize])
            except zlib.error as exc:
                raise DeContainerError(f"Failed to inflate METADATA zlib block: {exc}") from exc
            if len(chunk) != usize:
                raise DeContainerError(
                    f"METADATA zlib block inflated to {len(chunk)} bytes (expected {usize})."
                )
            out.extend(chunk)
            pos += csize

    if len(out) < 4:
        raise DeContainerError("Decompressed METADATA missing 4-byte text length prefix.")
    (text_len,) = struct.unpack_from("<I", out, 0)
    if text_len != len(out) - 4:
        raise DeContainerError(
            f"METADATA text length prefix ({text_len}) does not match decompressed size ({len(out) - 4})."
        )
    return bytes(out[4 : 4 + text_len]).decode("latin-1")


def compress_ue_metadata(text: str, chunk_size: int = UE_COMPRESSION_CHUNK_SIZE) -> bytes:
    """Encode Latin-1 METADATA symbol text into a valid Unreal FArchive::SerializeCompressed section."""
    text_bytes = text.encode("latin-1")
    uncomp = struct.pack("<I", len(text_bytes)) + text_bytes
    records = bytearray()
    for off in range(0, len(uncomp), chunk_size):
        slice_u = uncomp[off : off + chunk_size]
        slice_c = zlib.compress(slice_u, level=6)
        records.extend(
            struct.pack(
                "<qqqqqq",
                UE_PACKAGE_FILE_TAG,
                chunk_size,
                len(slice_c),
                len(slice_u),
                len(slice_c),
                len(slice_u),
            )
        )
        records.extend(slice_c)
    return struct.pack("<I", len(records)) + bytes(records)


# ---------------------------------------------------------------------------
# Compiler symbol table parsing & cross-revision remapping
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DeSymbolTable:
    """Parsed compiler symbol table from a GTA:SA DE METADATA section."""
    # (SCOPE, canonical_var_name) -> (script_space_offset, cell_count)
    globals_by_key: dict[tuple[str, str], tuple[int, int]]
    # All labels in MAIN (addr < main_script_size): label_name -> byte_offset
    labels_main: dict[str, int]
    # All SyncPoints in MAIN (if present): sync_id_hex -> byte_offset
    sync_points_main: dict[str, int]
    global_count: int
    label_count: int
    sync_point_count: int
    mission_count: int
    streamed_count: int
    metadata_sha256: str


def _canonical_var_name(name: str) -> str:
    return name[12:] if name.startswith("UNUSED_GVAR_") else name


def parse_de_symbol_table(
    text: str,
    var_space_size: int,
    main_script_size: int,
    metadata_sha256: str = "",
) -> DeSymbolTable:
    """Parse //Globalvariables, //Labels, //SyncPoints, //Mission, //Streamed from METADATA text."""
    raw_globs: list[tuple[str, str, int]] = []
    labels_main: dict[str, int] = {}
    sync_points_main: dict[str, int] = {}
    label_count = 0
    sync_point_count = 0
    mission_count = 0
    streamed_count = 0
    section: str | None = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("//"):
            directive = line[2:].strip()
            word = directive.split()[0].split(",")[0]
            if word.startswith("End"):
                section = None
            elif word in ("Globalvariables", "Labels", "SyncPoints", "Mission", "Streamed"):
                section = word
            continue

        if section == "Globalvariables":
            parts = line.split(",")
            if len(parts) >= 5:
                try:
                    idx = int(parts[3])
                except ValueError:
                    continue
                raw_globs.append((parts[0].strip().upper(), parts[1].strip().upper(), idx))
        elif section == "Labels":
            parts = line.split(",")
            if len(parts) == 3:
                try:
                    addr = int(parts[2])
                except ValueError:
                    continue
                label_count += 1
                if 0 <= addr < main_script_size:
                    labels_main[parts[0].strip().upper()] = addr
        elif section == "SyncPoints":
            parts = line.split(",")
            if len(parts) == 2:
                try:
                    addr = int(parts[1])
                except ValueError:
                    continue
                sync_point_count += 1
                if 0 <= addr < main_script_size:
                    sync_points_main[parts[0].strip().upper()] = addr
        elif section == "Mission":
            mission_count += 1
        elif section == "Streamed":
            streamed_count += 1

    if not raw_globs:
        raise DeContainerError("METADATA symbol table contains no global variables.")

    raw_globs.sort(key=lambda x: x[2])
    globals_by_key: dict[tuple[str, str], tuple[int, int]] = {}
    for i, (scope, name, idx) in enumerate(raw_globs):
        nxt = raw_globs[i + 1][2] if i + 1 < len(raw_globs) else (var_space_size - 8)
        n_cells = max(1, (nxt - idx) // 4)
        globals_by_key[(scope, _canonical_var_name(name))] = (idx + 8, n_cells)

    return DeSymbolTable(
        globals_by_key=globals_by_key,
        labels_main=labels_main,
        sync_points_main=sync_points_main,
        global_count=len(raw_globs),
        label_count=label_count,
        sync_point_count=sync_point_count,
        mission_count=mission_count,
        streamed_count=streamed_count,
        metadata_sha256=metadata_sha256,
    )


def build_symbol_global_segments(src: DeSymbolTable, dst: DeSymbolTable) -> list[list[int]]:
    """Build exact monotonic [src_start, src_end_inclusive, delta] segments between any two DE symbol tables."""
    cell_map: dict[int, int] = {}
    shared = set(src.globals_by_key) & set(dst.globals_by_key)
    for key in sorted(shared, key=lambda k: src.globals_by_key[k][0]):
        s_off, s_cnt = src.globals_by_key[key]
        d_off, d_cnt = dst.globals_by_key[key]
        for i in range(min(s_cnt, d_cnt)):
            cell_map[s_off + 4 * i] = d_off + 4 * i

    segs: list[list[int]] = []
    for s_off in sorted(cell_map):
        d_off = cell_map[s_off]
        delta = d_off - s_off
        if segs and segs[-1][2] == delta and segs[-1][1] + 4 == s_off:
            segs[-1][1] = s_off
        else:
            segs.append([s_off, s_off, delta])
    return segs


def build_symbol_label_anchors(src: DeSymbolTable, dst: DeSymbolTable) -> list[list[int]]:
    """Build compact piecewise-constant [src_addr, dst_addr] MAIN label anchors between two DE symbol tables."""
    shared = sorted(
        (src.labels_main[k], dst.labels_main[k])
        for k in set(src.labels_main) & set(dst.labels_main)
    )
    anchors: list[list[int]] = []
    for s_addr, d_addr in shared:
        delta = d_addr - s_addr
        if not anchors or (anchors[-1][1] - anchors[-1][0]) != delta:
            anchors.append([s_addr, d_addr])
    return anchors


def map_ip_via_anchors(anchors: list[list[int]], ip: int) -> int:
    """Project a MAIN script IP through sorted [src_addr, dst_addr] label anchors."""
    if not anchors or ip == 0:
        return ip
    src_addrs = [a[0] for a in anchors]
    pos = bisect.bisect_right(src_addrs, ip) - 1
    if pos < 0:
        return ip
    s_addr, d_addr = anchors[pos]
    return ip + (d_addr - s_addr)


@functools.lru_cache(maxsize=4)
def load_bundled_de_metadata(revision: int) -> bytes:
    """Load the bundled verbatim METADATA section for DE rev 41 or rev 33."""
    if revision == DE_REVISION_41:
        fname = "de_metadata_r41.bin"
    elif revision == DE_REVISION_33:
        fname = "de_metadata_r33.bin"
    else:
        raise DeContainerError(
            f"No bundled METADATA template for Definitive Edition revision {revision}. "
            "Pass --de-template <any_de_save.sav> from your target installation instead."
        )
    path = Path(__file__).parent / "data" / fname
    if not path.exists():
        raise DeContainerError(
            f"Bundled DE METADATA file {path} is missing. "
            "Pass --de-template <any_de_save.sav> or regenerate assets via scripts/generate_mappings.py."
        )
    return path.read_bytes()


@functools.lru_cache(maxsize=4)
def load_bundled_de_symbol_table(revision: int, var_space_size: int, main_script_size: int) -> DeSymbolTable:
    """Parse and cache the bundled DE symbol table for rev 41 or rev 33."""
    raw = load_bundled_de_metadata(revision)
    sha = hashlib.sha256(raw).hexdigest()
    return parse_de_symbol_table(decompress_ue_metadata(raw), var_space_size, main_script_size, metadata_sha256=sha)


def is_de_save_bytes(data: bytes) -> bool:
    """Quick check whether raw bytes begin with the Definitive Edition 00 FF 00 FF magic."""
    return len(data) >= 40 and data[:4] == DE_MAGIC
