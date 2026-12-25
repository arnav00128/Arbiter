import ctypes
import hashlib
import math
import sys
from dataclasses import dataclass
from pathlib import Path

_PACKER_NAMES = (
    b"UPX0",
    b"UPX1",
    b"UPX2",
    b".aspack",
    b".adata",
    b".vmp",
    b".vmp0",
    b".vmp1",
    b"Themida",
    b".themida",
    b".petite",
    b"FSG!",
    b".enigma",
)


class _CPeInfo(ctypes.Structure):
    _fields_ = [
        ("is_pe", ctypes.c_int32),
        ("is_64bit", ctypes.c_int32),
        ("num_sections", ctypes.c_uint32),
        ("entry_point", ctypes.c_uint64),
        ("packer_sections", ctypes.c_uint32),
        ("max_section_entropy", ctypes.c_double),
    ]


@dataclass
class PeInfo:
    is_pe: bool
    is_64bit: bool
    num_sections: int
    entry_point: int
    packer_sections: int
    max_section_entropy: float


def _find_lib() -> Path | None:
    if sys.platform == "win32":
        names = ("sentinel_core.dll",)
    elif sys.platform == "darwin":
        names = ("libsentinel_core.dylib", "sentinel_core.dylib")
    else:
        names = ("libsentinel_core.so", "sentinel_core.so")

    root = Path(__file__).resolve().parent.parent
    crate_target = root / "crates" / "sentinel_core" / "target"
    search_dirs = (
        Path(__file__).resolve().parent,
        crate_target / "release",
        crate_target / "debug",
    )
    for d in search_dirs:
        for name in names:
            cand = d / name
            if cand.is_file():
                return cand
    return None


def _load_lib() -> tuple[ctypes.CDLL | None, str | None]:
    lib_path = _find_lib()
    if lib_path is None:
        return None, None

    try:
        lib = ctypes.CDLL(str(lib_path))

        lib.sentinel_version.argtypes = []
        lib.sentinel_version.restype = ctypes.c_char_p

        lib.sentinel_sha256.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]
        lib.sentinel_sha256.restype = ctypes.c_int32

        lib.sentinel_dual_hash.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        lib.sentinel_dual_hash.restype = ctypes.c_int32

        # c_void_p so null bytes in binary buffers dont cut it short
        lib.sentinel_entropy.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        lib.sentinel_entropy.restype = ctypes.c_double

        lib.sentinel_check_pe.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(_CPeInfo),
        ]
        lib.sentinel_check_pe.restype = ctypes.c_int32

        ver = lib.sentinel_version()
        return lib, ver.decode("ascii") if ver else "unknown"
    except OSError:
        return None, None


_LIB, _LIB_VERSION = _load_lib()


def using_native() -> bool:
    return _LIB is not None


def native_version() -> str | None:
    return _LIB_VERSION


def dual_hash(path: str | Path) -> tuple[str, str] | None:
    # returns sha256 and md5 hex or none if we cant read the file
    path_str = str(path)
    if _LIB is not None:
        sha_buf = ctypes.create_string_buffer(65)
        md5_buf = ctypes.create_string_buffer(33)
        rc = _LIB.sentinel_dual_hash(path_str.encode("utf-8"), sha_buf, 65, md5_buf, 33)
        if rc == 0:
            return sha_buf.value.decode("ascii"), md5_buf.value.decode("ascii")
        if rc == -1:
            return None

    try:
        sha = hashlib.sha256()
        md5 = hashlib.md5()
        with open(path_str, "rb") as f:
            while chunk := f.read(65536):
                sha.update(chunk)
                md5.update(chunk)
        return sha.hexdigest(), md5.hexdigest()
    except OSError:
        return None


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    if _LIB is not None:
        buf = ctypes.create_string_buffer(data, len(data))
        return float(_LIB.sentinel_entropy(buf, len(data)))

    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    out = 0.0
    for c in counts:
        if c:
            p = c / total
            out -= p * math.log2(p)
    return out


def check_pe(data: bytes) -> PeInfo | None:
    if len(data) < 64 or data[:2] != b"MZ":
        return None

    if _LIB is not None:
        buf = ctypes.create_string_buffer(data, len(data))
        raw = _CPeInfo()
        rc = _LIB.sentinel_check_pe(buf, len(data), ctypes.byref(raw))
        if rc != 0 or raw.is_pe != 1:
            return None
        return PeInfo(
            is_pe=True,
            is_64bit=bool(raw.is_64bit),
            num_sections=int(raw.num_sections),
            entry_point=int(raw.entry_point),
            packer_sections=int(raw.packer_sections),
            max_section_entropy=float(raw.max_section_entropy),
        )

    # python fallback if rust dll isnt built yet
    pe_off = int.from_bytes(data[0x3C:0x40], "little")
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return None

    file_hdr = pe_off + 4
    num_sections = int.from_bytes(data[file_hdr + 2 : file_hdr + 4], "little")
    opt_size = int.from_bytes(data[file_hdr + 16 : file_hdr + 18], "little")
    opt_hdr = file_hdr + 20

    is_64 = False
    entry_point = 0
    if opt_size >= 2 and opt_hdr + 2 <= len(data):
        is_64 = int.from_bytes(data[opt_hdr : opt_hdr + 2], "little") == 0x20B
    if opt_size >= 20 and opt_hdr + 20 <= len(data):
        entry_point = int.from_bytes(data[opt_hdr + 16 : opt_hdr + 20], "little")

    sec_table = opt_hdr + opt_size
    packer_hits = 0
    max_ent = 0.0
    for i in range(num_sections):
        sh = sec_table + i * 40
        if sh + 40 > len(data):
            break
        raw_name = data[sh : sh + 8].split(b"\x00", 1)[0].lower()
        if any(raw_name == p.lower() for p in _PACKER_NAMES):
            packer_hits += 1
        size_raw = int.from_bytes(data[sh + 16 : sh + 20], "little")
        ptr_raw = int.from_bytes(data[sh + 20 : sh + 24], "little")
        if size_raw > 0 and ptr_raw < len(data):
            end = min(ptr_raw + size_raw, len(data))
            if end > ptr_raw:
                ent = entropy(data[ptr_raw:end])
                if ent > max_ent:
                    max_ent = ent

    return PeInfo(
        is_pe=True,
        is_64bit=is_64,
        num_sections=num_sections,
        entry_point=entry_point,
        packer_sections=packer_hits,
        max_section_entropy=max_ent,
    )
