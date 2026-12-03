"""ESP-IDF application images: what the image says about itself.

A ``.bin`` built by ESP-IDF (or by Arduino and PlatformIO on top of it) is not a raw
dump. It starts with the image header Espressif's ROM loader reads (magic ``0xE9``,
the segment count, then the chip id in the extended header) and its first flash data
segment opens with the application descriptor, ``esp_app_desc_t``
(``components/esp_app_format/include/esp_app_desc.h``)::

    uint32_t magic_word;        0xABCD5432
    uint32_t secure_version;
    uint32_t reserv1[2];
    char     version[32];       the application's own version (PROJECT_VER)
    char     project_name[32];
    char     time[16], date[16];
    char     idf_ver[32];       the ESP-IDF release it was built with ("v5.5.5")
    uint8_t  app_elf_sha256[32];

That names the ESP-IDF release every such firmware carries, with NVD's CPE for it,
and the chip, without reading a single function. Nothing here is guessed: a field
that is empty in the image is not reported.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from typing import List, Optional, Tuple

IMAGE_MAGIC = 0xE9
APP_DESC_MAGIC = 0xABCD5432
HEADER_SIZE = 24            # common header (8) + extended header (16)
SEGMENT_HEADER = 8
MAX_SEGMENTS = 16

# esp_chip_id_t in the extended header
CHIPS = {0: "ESP32", 2: "ESP32-S2", 5: "ESP32-C3", 9: "ESP32-S3", 12: "ESP32-C2",
         13: "ESP32-C6", 16: "ESP32-H2", 18: "ESP32-P4", 20: "ESP32-C61", 23: "ESP32-C5"}
RISCV_CHIPS = {5, 12, 13, 16, 18, 20, 23}

# What system_get_sdk_version() returns on an ESP8266 NONOS SDK build, on its own
# in the image's strings: "2.2.2-dev(38a443e)", "3.0.5(b29dcd3)".
_NONOS_SDK = re.compile(rb"\x00(\d\.\d\.\d{1,2}(?:-dev)?\([0-9a-f]{7,8}\))\x00")
_IDF_VERSION = re.compile(r"^v?(\d+\.\d+(?:\.\d+)?)(?:-(?:dev|beta\d*|rc\d*))?")


@dataclass
class EspImage:
    chip: Optional[str]
    arch: Optional[str]             # xtensa | riscv
    segments: List[Tuple[int, int, int]]   # (load address, offset in file, length)
    idf_version: Optional[str] = None       # as written ("v5.5.5", "5.5.5-dirty")
    project: Optional[str] = None
    app_version: Optional[str] = None
    elf_sha256: Optional[str] = None
    sdk_version: Optional[str] = None       # ESP8266 NONOS SDK, "2.2.2-dev(38a443e)"


def _text(raw: bytes) -> Optional[str]:
    value = raw.split(b"\0", 1)[0].decode("ascii", "replace").strip()
    return value or None


def _segments(data: bytes, at: int, count: int) -> Optional[List[Tuple[int, int, int]]]:
    out: List[Tuple[int, int, int]] = []
    for _ in range(count):
        if at + SEGMENT_HEADER > len(data):
            return None
        addr, length = struct.unpack_from("<II", data, at)
        at += SEGMENT_HEADER
        if length == 0 or at + length > len(data):
            return None
        out.append((addr, at, length))
        at += length
    return out


def parse_esp_image(data: bytes) -> Optional[EspImage]:
    """The header, segments and application descriptor of an ESP-IDF app image (or the
    segments of an ESP8266 one, whose header has no extended part), or None when *data*
    is neither."""
    if len(data) < HEADER_SIZE + SEGMENT_HEADER or data[0] != IMAGE_MAGIC:
        return None
    count = data[1]
    if not 1 <= count <= MAX_SEGMENTS:
        return None
    chip_id = struct.unpack_from("<H", data, 12)[0]
    segments = _segments(data, HEADER_SIZE, count) if chip_id in CHIPS else None
    if segments is not None:
        image = EspImage(chip=CHIPS[chip_id],
                         arch="riscv" if chip_id in RISCV_CHIPS else "xtensa",
                         segments=segments)
    else:
        # ESP8266: the 8-byte common header and then the segments, which must all load
        # into the chip's memory map (0x3FFE8000 DRAM .. 0x40240000 and up for flash).
        segments = _segments(data, 8, count)
        if not segments or not all(0x3FF00000 <= a < 0x40400000 for a, _, _ in segments):
            return None
        image = EspImage(chip="ESP8266", arch="xtensa", segments=segments)
        m = _NONOS_SDK.search(data)
        if m:
            image.sdk_version = m.group(1).decode("ascii")
        return image
    for _, offset, length in segments:
        if length >= 256 and struct.unpack_from("<I", data, offset)[0] == APP_DESC_MAGIC:
            desc = data[offset:offset + 256]
            image.app_version = _text(desc[16:48])
            image.project = _text(desc[48:80])
            image.idf_version = _text(desc[112:144])
            sha = desc[144:176]
            if any(sha):
                image.elf_sha256 = sha.hex()
            break
    return image


def sdk_release(written: Optional[str]) -> Optional[str]:
    """``3.0.5(b29dcd3)`` -> ``3.0.5``; a ``-dev`` build of the SDK is between releases."""
    if not written or "-dev" in written:
        return None
    return written.split("(", 1)[0]


def idf_release(written: Optional[str]) -> Optional[str]:
    """``v5.5.5`` -> ``5.5.5``; a build between releases (``v5.3-dev-1234-gabc``) has
    no release of its own."""
    if not written:
        return None
    m = _IDF_VERSION.match(written.strip())
    if not m or "-dev" in written or re.search(r"-\d+-g[0-9a-f]+", written):
        return None
    return m.group(1)
