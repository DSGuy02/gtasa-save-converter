"""GTA: San Andreas bidirectional save file converter (Classic PC <-> Classic Android <-> Definitive Edition)."""
from .converter import (
    ConversionError,
    ConversionResult,
    convert_android_to_de,
    convert_android_to_pc,
    convert_de_revision,
    convert_de_to_android,
    convert_de_to_pc,
    convert_pc_to_android,
    convert_pc_to_de,
    convert_pc_version,
    convert_save_bytes,
    convert_save_file,
)
from .de_container import (
    DeContainerError,
    DeSymbolTable,
    compute_de_seal,
    decompress_ue_metadata,
    detect_de_seal,
    parse_de_symbol_table,
)
from .models import SavedSaveFile
from .parser import SaveFormatError, compute_checksum, detect_platform, parse_save_bytes, parse_save_file
from .serializer import serialize_save_bytes, write_save_file

__all__ = [
    "ConversionError",
    "ConversionResult",
    "DeContainerError",
    "DeSymbolTable",
    "SaveFormatError",
    "SavedSaveFile",
    "compute_checksum",
    "compute_de_seal",
    "convert_android_to_de",
    "convert_android_to_pc",
    "convert_de_revision",
    "convert_de_to_android",
    "convert_de_to_pc",
    "convert_pc_to_android",
    "convert_pc_to_de",
    "convert_pc_version",
    "convert_save_bytes",
    "convert_save_file",
    "decompress_ue_metadata",
    "detect_de_seal",
    "detect_platform",
    "parse_de_symbol_table",
    "parse_save_bytes",
    "parse_save_file",
    "serialize_save_bytes",
    "write_save_file",
]
__version__ = "2.0.0"
