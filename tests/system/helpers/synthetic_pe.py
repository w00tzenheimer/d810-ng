"""Write a minimal x64 PE from hand-assembled code, for generated test inputs."""

from __future__ import annotations

import pathlib
import struct

IMAGE_BASE = 0x180000000
TEXT_RVA = 0x1000
DATA_RVA = 0x2000
_FILE_ALIGN = 0x200
_SECTION_SIZE = 0x1000


def rip_relative(opcode: bytes, at: int, target: int) -> bytes:
    """Encode *opcode* followed by the displacement from *at* to *target*."""
    return opcode + struct.pack("<i", target - (at + len(opcode) + 4))


def write_pe(
    destination: pathlib.Path,
    code: dict[int, bytes],
    data: dict[int, bytes],
    entry_rva: int,
) -> None:
    """Write a DLL with one code and one writable data section, keyed by RVA."""
    text = bytearray(b"\xcc" * _SECTION_SIZE)
    for rva, body in code.items():
        text[rva - TEXT_RVA : rva - TEXT_RVA + len(body)] = body
    cells = bytearray(_SECTION_SIZE)
    for rva, value in data.items():
        cells[rva - DATA_RVA : rva - DATA_RVA + len(value)] = value
    if len(text) != _SECTION_SIZE or len(cells) != _SECTION_SIZE:
        raise ValueError("section contents do not fit")

    dos = bytearray(0x40)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = struct.pack("<HHIIIHH", 0x8664, 2, 0, 0, 0, 0xF0, 0x2022)
    optional = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20B, 14, 0, _SECTION_SIZE, _SECTION_SIZE, 0, entry_rva, TEXT_RVA,
        IMAGE_BASE, _SECTION_SIZE, _FILE_ALIGN,
        6, 0, 0, 0, 6, 0, 0,
        DATA_RVA + _SECTION_SIZE, _FILE_ALIGN, 0, 2, 0,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    ) + bytes(16 * 8)  # fmt: skip

    def section(name: bytes, rva: int, raw: int, flags: int) -> bytes:
        return name.ljust(8, b"\0") + struct.pack(
            "<IIIIIIHHI", _SECTION_SIZE, rva, _SECTION_SIZE, raw, 0, 0, 0, 0, flags
        )

    headers = (
        bytes(dos)
        + b"PE\0\0"
        + coff
        + optional
        + section(b".text", TEXT_RVA, _FILE_ALIGN, 0x60000020)
        + section(b".data", DATA_RVA, _FILE_ALIGN + _SECTION_SIZE, 0xC0000040)
    )
    destination.write_bytes(headers.ljust(_FILE_ALIGN, b"\0") + text + cells)
