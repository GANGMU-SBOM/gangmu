"""ESP-IDF and ESP8266 application images: the SDK release the image states."""

import json
import struct

from gangmu.cli import main
from gangmu.espimage import idf_release, parse_esp_image


def _desc(idf: str, project: str = "", version: str = "") -> bytes:
    d = struct.pack("<IIII", 0xABCD5432, 0, 0, 0)
    d += version.encode().ljust(32, b"\0") + project.encode().ljust(32, b"\0")
    d += b"12:00:00".ljust(16, b"\0") + b"Dec  1 2026".ljust(16, b"\0")
    d += idf.encode().ljust(32, b"\0") + bytes(range(32))
    return d.ljust(256, b"\0")


def _esp32(idf: str, chip: int = 0, **kw) -> bytes:
    segs = [(0x3F400020, _desc(idf, **kw) + b"\x11" * 64), (0x40080000, b"\x22" * 128)]
    head = struct.pack("<BBBBI", 0xE9, len(segs), 2, 0x20, 0x40080400)
    ext = struct.pack("<B3sHBHH4sB", 0xEE, b"\0\0\0", chip, 0, 0, 0xFFFF, b"\0" * 4, 1)
    body = b"".join(struct.pack("<II", a, len(d)) + d for a, d in segs)
    return head + ext + body + b"\0" * 32


def test_the_descriptor_names_the_idf_release_chip_and_project():
    image = parse_esp_image(_esp32("v5.5.5", chip=9, project="thermostat", version="1.4.2"))
    assert (image.chip, image.arch, image.idf_version) == ("ESP32-S3", "xtensa", "v5.5.5")
    assert (image.project, image.app_version) == ("thermostat", "1.4.2")
    assert idf_release(image.idf_version) == "5.5.5"
    assert parse_esp_image(_esp32("v5.3.1", chip=5)).arch == "riscv"      # ESP32-C3


def test_a_build_between_releases_names_none():
    assert idf_release("v5.4-dev-1234-gabcdef0") is None
    assert idf_release("v5.2.2-15-g1234567") is None
    assert idf_release("5.5.5") == "5.5.5" and idf_release("v5.1-rc2") == "5.1"


def test_an_esp8266_image_and_its_sdk_string():
    code = b"\x33" * 64 + b"\0SDK ver: %s compiled @\0" + b"\x002.2.2-dev(38a443e)\x00" + b"\x44" * 32
    data = struct.pack("<BBBBI", 0xE9, 1, 0, 0x20, 0x4010F000) + struct.pack(
        "<II", 0x4010F000, len(code)) + code + b"\0" * 64
    image = parse_esp_image(data)
    assert (image.chip, image.sdk_version) == ("ESP8266", "2.2.2-dev(38a443e)")


def test_other_bins_are_not_esp_images():
    assert parse_esp_image(b"\x00" * 4096) is None
    assert parse_esp_image(b"\xE9" + b"\x05" + b"\xff" * 4000) is None      # segments run off


def test_a_scan_of_the_image_reports_esp_idf_with_its_cpe(tmp_path):
    fw = tmp_path / "fw"
    fw.mkdir()
    (fw / "app.bin").write_bytes(_esp32("v5.5.5", project="thermostat", version="1.4.2"))
    out = tmp_path / "out.json"
    assert main(["scan", str(fw / "app.bin"), "--format", "json", "-o", str(out)]) == 0
    data = json.loads(out.read_text())
    (idf,) = [f for f in data["findings"] if f["rule_id"] == "binary/esp-idf"]
    assert idf["version"] == "5.5.5"
    assert idf["cpe"] == "cpe:2.3:a:espressif:esp-idf:5.5.5:*:*:*:*:*:*:*"
    assert data["binaries"][0]["product"] == {"name": "thermostat", "version": "1.4.2",
                                              "chip": "ESP32"}
