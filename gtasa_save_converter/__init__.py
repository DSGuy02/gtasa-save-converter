"""GTA: San Andreas bidirectional PC <-> Android (non-Definitive) save file converter."""
from .converter import (
    ConversionError,
    ConversionResult,
    convert_android_to_pc,
    convert_pc_to_android,
    convert_pc_version,
    convert_save_bytes,
    convert_save_file,
)
from .models import SavedSaveFile
from .parser import SaveFormatError, compute_checksum, detect_platform, parse_save_bytes, parse_save_file
from .serializer import serialize_save_bytes, write_save_file

__all__ = [
    "ConversionError",
    "ConversionResult",
    "SaveFormatError",
    "SavedSaveFile",
    "compute_checksum",
    "convert_android_to_pc",
    "convert_pc_to_android",
    "convert_pc_version",
    "convert_save_bytes",
    "convert_save_file",
    "detect_platform",
    "parse_save_bytes",
    "parse_save_file",
    "serialize_save_bytes",
    "write_save_file",
]
__version__ = "1.0.0"
