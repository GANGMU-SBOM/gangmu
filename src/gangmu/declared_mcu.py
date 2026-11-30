"""MCU vendors' own peripheral libraries, as components.

A firmware tree built on a Chinese MCU carries the vendor's standard peripheral library
or driver library, copied in from the vendor's SDK, and its device header states the
library's release in macros modelled on ST's Standard Peripheral Library:

=================  ===============================================  ================
vendor             macros                                           example
=================  ===============================================  ================
WCH (CH32)         ``__CH32V30x_STDPERIPH_VERSION_MAIN`` / ``SUB``  3.2
Nations (N32)      ``__N32G031_STDPERIPH_VERSION_MAIN/SUB1/SUB2``   1.0.0
Geehy (APM32)      ``__APM32F0_DEVICE_VERSION_MAIN/SUB1/SUB2``      1.0.3
Artery (AT32)      ``__AT32F435_437_LIBRARY_VERSION_MAJOR/MIDDLE/…`` 2.1.0
XHSC/HDSC (HC32)   ``HC32_DDL_VERSION_MAIN/SUB1/SUB2``              1.3.1
ST (STM32 SPL)     ``__STM32F10X_STDPERIPH_VERSION_MAIN/SUB1/SUB2`` 3.5.0
=================  ===============================================  ================

GigaDevice states it in the header's Doxygen block instead:
``\\version 2019-6-5, V1.0.0, firmware for GD32VF103``.

The vendor is the upstream of its own library, so the version is the release; no CPE is
published for these, and none is claimed. The library is reported at the directory that
holds it: the header's ``inc``/``Include`` folder's parent, or the nearest enclosing
folder named like a library (``Peripheral``, ``*_Firmware_Library``, ``*StdPeriph*``).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .declared import Declaration
from .declared_build import _walk

ECOSYSTEM_MCU_LIBRARY = "mcu-library"

# file-name prefix -> (supplier, display prefix)
VENDORS: Dict[str, Tuple[str, str]] = {
    "ch32": ("Nanjing Qinheng Microelectronics (WCH)", "WCH"),
    "n32": ("Nations Technologies", "Nations"),
    "apm32": ("Geehy Semiconductor", "Geehy"),
    "at32": ("Artery Technology", "Artery"),
    "hc32": ("Xiaohua Semiconductor (XHSC, formerly HDSC)", "XHSC"),
    "gd32": ("GigaDevice Semiconductor", "GigaDevice"),
    "stm32": ("STMicroelectronics", "ST"),
}
_HEADER = re.compile(r"^(ch32|n32|apm32|at32|hc32|gd32|stm32)[a-z0-9_]*\.h$", re.I)
_MACRO = re.compile(
    r"#define\s+_*(?P<fam>[A-Z][A-Za-z0-9_]*?)_(?P<kind>STDPERIPH|DEVICE|LIBRARY|DDL|LL)"
    r"_VERSION_(?P<part>MAIN|MAJOR|SUB1|SUB2|SUB|MIDDLE|MINOR)\s+\(?\s*"
    r"(?:0x(?P<hex>[0-9A-Fa-f]+)|(?P<dec>\d+))")
_GD32 = re.compile(r"\\version\s+[\d-]+,\s*V(?P<v>\d+(?:\.\d+)+),\s*firmware for\s+"
                   r"(?P<fam>GD32\w+)", re.I)
_ORDER = {"MAIN": 0, "MAJOR": 0, "SUB1": 1, "SUB": 1, "MIDDLE": 1, "SUB2": 2, "MINOR": 2}
_KINDS = {"STDPERIPH": "standard peripheral library", "DEVICE": "device support",
          "LIBRARY": "firmware library", "DDL": "driver library", "LL": "driver library"}
_LIBRARY_DIR = re.compile(r"(?i)(firmware_?lib|_library$|stdperiph|^peripheral$|_ddl$|"
                          r"^ddl$|_ll_driver$)")
_HEAD_BYTES = 64 * 1024


def read_mcu_libraries(root: Path) -> List[Declaration]:
    root = Path(root).resolve()
    out: Dict[Tuple[str, Path], Declaration] = {}
    for here, files in _walk(root, 10):
        for fname in sorted(files):
            if not _HEADER.match(fname):
                continue
            found = _read_header(here / fname)
            if found is None:
                continue
            prefix, family, kind, version = found
            supplier, label = VENDORS[prefix]
            directory = _library_dir(root, here)
            name = f"{family} {_KINDS[kind]}"
            key = (name.lower(), directory)
            if key in out:
                continue
            rel = (here / fname).relative_to(root).as_posix()
            out[key] = Declaration(
                ecosystem=ECOSYSTEM_MCU_LIBRARY, name=name, directory=directory,
                source=rel, version=version, version_is_upstream=True,
                supplier=supplier, display_name=f"{label} {name}",
                description=(f"{rel} states {label} {name} {version}; the vendor's "
                             "drivers in this directory belong to this release"))
    return list(out.values())


def _read_header(path: Path) -> Optional[Tuple[str, str, str, str]]:
    try:
        with open(path, "rb") as handle:
            text = handle.read(_HEAD_BYTES).decode("utf-8", "replace")
    except OSError:
        return None
    prefix = _HEADER.match(path.name).group(1).lower()      # type: ignore[union-attr]
    parts: Dict[str, Dict[int, int]] = {}
    kinds: Dict[str, str] = {}
    for m in _MACRO.finditer(text):
        fam = m.group("fam")
        if not fam.lower().startswith(prefix) and not (prefix == "hc32" and fam == "HC32"):
            continue
        if prefix == "stm32" and m.group("kind") != "STDPERIPH":
            continue                    # CMSIS and HAL macros: declared_packs reads those
        value = int(m.group("hex"), 16) if m.group("hex") else int(m.group("dec"))
        parts.setdefault(fam, {})[_ORDER[m.group("part")]] = value
        kinds[fam] = m.group("kind")
    for fam, got in parts.items():
        if 0 in got and 1 in got:
            numbers = [got[i] for i in sorted(got)]
            family = _family(fam, path)
            return prefix, family, kinds[fam], ".".join(str(n) for n in numbers)
    if prefix == "gd32":
        doc = _GD32.search(text)
        if doc:
            return prefix, doc.group("fam").upper(), "STDPERIPH", doc.group("v")
    return None


def _family(macro_family: str, path: Path) -> str:
    """``CH32V30x`` and ``N32G031`` from the macros; ``HC32`` is named by its file."""
    if macro_family == "HC32":
        stem = path.stem.upper()
        return stem.split("_")[0] if stem.startswith("HC32F") else "HC32"
    fam = macro_family.replace("X_", "x_")
    return re.sub(r"X$", "x", fam)


def _library_dir(root: Path, here: Path) -> Path:
    """The folder the library is: the nearest library-named one above the header (up
    to five levels, inside the scan), else the parent of ``inc``/``Include``."""
    probe = here
    for _ in range(5):
        if probe == root or root not in probe.parents:
            break
        if _LIBRARY_DIR.search(probe.name):
            return probe
        probe = probe.parent
    if here.name.lower() in ("inc", "include") and here.parent != root:
        return here.parent
    return here
