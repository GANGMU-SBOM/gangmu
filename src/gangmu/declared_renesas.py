"""Renesas FSP (RA family): the package itself, and what its configuration selects.

An RA project made with e2 studio or the FSP configurator carries ``configuration.xml``.
It names the FSP release (``#FSPVersion#``) and lists every software component the
project selected, each with its vendor and its pack version. Code generation then
copies the selected sources into ``ra/`` (the FSP drivers under ``ra/fsp``, third-party
code under ``ra/arm``, ``ra/aws``, ``ra/microsoft``...). A project as it is committed
often has no ``ra/`` at all, because it is generated at build time; the configuration
is then the only record of what the firmware will contain.

Renesas FSP
    ``ra/fsp/inc/fsp_version.h`` states ``FSP_VERSION_STRING``; failing that, the
    configuration's ``#FSPVersion#``. FSP is the component that the ``ra/fsp`` drivers
    belong to, so it is reported there.
Third-party components
    The version in the configuration is the version of Renesas's *pack*, written
    ``<version>+fsp.<fsp>`` or ``<version>+renesas.<n>.fsp.<fsp>``. For most packs the
    part before ``+`` is the upstream release (Mbed TLS 3.6.6, FreeRTOS 11.1.0,
    CMSIS 6.1.0). Not for all: the ``Arm.LittleFS 2.2.1+renesas.1`` pack carries
    littlefs 2.9. Only the packs in :data:`PACKS` known to follow the upstream number
    are taken as upstream; any other version is reported as a pack version, and where
    the generated sources are present the code itself decides the release.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from xml.etree import ElementTree

from .declared import Declaration
from .declared_build import _read, _walk

ECOSYSTEM_RENESAS_FSP = "renesas-fsp"
SUPPLIER_RENESAS = "Renesas Electronics Corporation"
FSP_NAME = "Renesas FSP"
FSP_URL = "https://github.com/renesas/fsp"
FSP_LICENSE = "BSD-3-Clause"

_FSP_STRING = re.compile(r'#define\s+FSP_VERSION_STRING\s+\(?\s*"([^"]+)"')
_FSP_PART = re.compile(r"#define\s+FSP_VERSION_(MAJOR|MINOR|PATCH)\s+\(?(\d+)U?\)?")


@dataclass(frozen=True)
class Pack:
    name: str                          # the upstream name, as the rule base writes it
    upstream: bool                     # the pack's number is the upstream release
    generated: Tuple[str, ...] = ()    # where code generation puts it, under the project
    url: Optional[str] = None


# (vendor, group, subgroup prefix) -> the upstream component. Keys are lower case;
# the subgroup is matched as a prefix so that FreeRTOS's heap_1..heap_5 are one key.
PACKS: Dict[Tuple[str, str, str], Pack] = {
    ("arm", "main", "corem"): Pack("Arm CMSIS-Core (CMSIS {major})", True,
                                   ("ra/arm/CMSIS_6", "ra/arm/CMSIS_5")),
    ("arm", "crypto", "mbedcrypto"): Pack("Mbed TLS", True, ("ra/arm/mbedtls",)),
    ("arm", "library", "littlefs"): Pack("littlefs", False, ("ra/arm/littlefs",)),
    ("aws", "freertos", "all"): Pack("FreeRTOS-Kernel", True, ("ra/aws/FreeRTOS/FreeRTOS",)),
    ("aws", "freertos", "heap_"): Pack("FreeRTOS-Kernel", True, ("ra/aws/FreeRTOS/FreeRTOS",)),
    ("aws", "freertos_plus", "freertos_plus_tcp"): Pack(
        "FreeRTOS-Plus-TCP", True, ("ra/aws/FreeRTOS/FreeRTOS-Plus/Source/FreeRTOS-Plus-TCP",)),
    ("aws", "freertos", "bufferallocation"): Pack(
        "FreeRTOS-Plus-TCP", True, ("ra/aws/FreeRTOS/FreeRTOS-Plus/Source/FreeRTOS-Plus-TCP",)),
    ("microsoft", "azure", "threadx"): Pack(
        "Eclipse ThreadX (Azure RTOS ThreadX)", True, ("ra/microsoft/azure/threadx",)),
    ("microsoft", "netx duo", ""): Pack(
        "Eclipse ThreadX NetX Duo (Azure RTOS NetX Duo)", True, ("ra/microsoft/azure/netxduo",)),
    ("microsoft", "filex", ""): Pack(
        "Eclipse ThreadX FileX (Azure RTOS FileX)", True, ("ra/microsoft/azure/filex",)),
    ("microsoft", "usbx", ""): Pack(
        "Eclipse ThreadX USBX (Azure RTOS USBX)", True, ("ra/microsoft/azure/usbx",)),
}


def read_renesas_fsp(root: Path) -> List[Declaration]:
    root = Path(root).resolve()
    out: List[Declaration] = []
    fsp_dirs = set()
    for here, files in _walk(root, 5):
        if "configuration.xml" in files:
            found = _read_configuration(root, here)
            for decl in found:
                if decl.name == FSP_NAME and decl.directory is not None:
                    fsp_dirs.add(decl.directory)
            out.extend(found)
        # FSP without a configuration beside it: the FSP repository, or a copy of
        # its ra/fsp tree in a project that keeps no configuration.xml.
        if here.name == "fsp" and here not in fsp_dirs and (here / "src").is_dir():
            header = here / "inc" / "fsp_version.h"
            version = _header_version(header)
            if version:
                fsp_dirs.add(here)
                out.append(_fsp_decl(root, here, version, header, manifest_only=False))
    return out


def _header_version(header: Path) -> Optional[str]:
    try:
        text = _read(header)
    except OSError:
        return None
    m = _FSP_STRING.search(text)
    if m:
        return m.group(1).strip()
    parts = dict(_FSP_PART.findall(text))
    if {"MAJOR", "MINOR", "PATCH"} <= set(parts):
        return f"{int(parts['MAJOR'])}.{int(parts['MINOR'])}.{int(parts['PATCH'])}"
    return None


def _fsp_decl(root: Path, where: Path, version: str, source: Path,
              manifest_only: bool) -> Declaration:
    rel = source.relative_to(root).as_posix()
    return Declaration(
        ecosystem=ECOSYSTEM_RENESAS_FSP, name=FSP_NAME, directory=where, source=rel,
        version=version, version_is_upstream=False, license=FSP_LICENSE,
        upstream_url=FSP_URL, supplier=SUPPLIER_RENESAS, display_name=FSP_NAME,
        manifest_only=manifest_only,
        description=(f"{rel} states Renesas FSP {version}; the FSP drivers, BSP and "
                     "middleware ports in this project belong to this release"
                     + ("" if not manifest_only else
                        " (the project's ra/ directory is not generated here, so the "
                        "configuration is the only record of it)")))


def _read_configuration(root: Path, here: Path) -> List[Declaration]:
    path = here / "configuration.xml"
    try:
        tree = ElementTree.fromstring(_read(path))
    except (ElementTree.ParseError, OSError):
        return []
    if tree.tag != "raConfiguration":
        return []                     # another tool's configuration.xml
    fsp_version = None
    for option in tree.iter("option"):
        if option.get("key") == "#FSPVersion#":
            fsp_version = (option.get("value") or "").strip() or None
    rel = path.relative_to(root).as_posix()
    out: List[Declaration] = []

    fsp_dir = here / "ra" / "fsp"
    header = fsp_dir / "inc" / "fsp_version.h"
    version = _header_version(header) if fsp_dir.is_dir() else None
    if version:
        out.append(_fsp_decl(root, fsp_dir, version, header, manifest_only=False))
    elif fsp_version:
        out.append(_fsp_decl(root, here, fsp_version, path, manifest_only=True))

    seen: Dict[str, Declaration] = {}
    for comp in tree.iter("component"):
        vendor = (comp.get("vendor") or "").strip()
        if not vendor or vendor.lower() == "renesas":
            continue                  # Renesas's own modules are FSP itself
        raw = (comp.get("version") or "").strip()
        group = (comp.get("group") or "").strip()
        subgroup = (comp.get("subgroup") or "").strip()
        pack = _pack(vendor, group, subgroup)
        base = raw.split("+", 1)[0] or None
        if base and "+" not in raw and fsp_version and base == fsp_version:
            base = None               # the FSP release, not the component's own
        upstream = bool(pack and pack.upstream and base)
        if pack:
            name = pack.name.format(major=(base or "6").split(".")[0])
        else:
            name = " ".join(p for p in (vendor, group, subgroup) if p)
        if name in seen:
            continue
        # an upstream release by its own number; otherwise the pack's whole number,
        # which no one will mistake for an upstream release
        version = base if upstream else (raw if base else None)
        generated = next((here / g for g in (pack.generated if pack else ())
                          if (here / g).is_dir()), None)
        kind = "the upstream release" if upstream else (
            "the pack's own number, not necessarily the upstream release; "
            "the code itself says which release it is" if version else "no version")
        seen[name] = Declaration(
            ecosystem=ECOSYSTEM_RENESAS_FSP, name=name,
            directory=generated or here, source=rel,
            version=version, version_is_upstream=upstream, display_name=name,
            manifest_only=generated is None,
            description=(f"FSP configuration {rel} selects {name} from the "
                         f"{vendor} pack" + (f" {raw}" if raw else "")
                         + f"; the version given is {kind}"
                         + ("" if generated else
                            "; the sources are not generated in this tree")))
    out.extend(seen.values())
    return out


def _pack(vendor: str, group: str, subgroup: str) -> Optional[Pack]:
    v, g, s = vendor.lower(), group.lower(), subgroup.lower()
    for (kv, kg, ks), pack in PACKS.items():
        if v == kv and g == kg and s.startswith(ks):
            return pack
    return None


# ------------------------------------------------------------ Smart Configurator (RX, RL78)

ECOSYSTEM_RENESAS_SMC = "renesas-smc"
SMC_GENERATED = "smc_gen"

# FIT modules that wrap another supplier's product: (display name, supplier).
_WRAPPED = {
    "r_emwin_rx": ("SEGGER emWin", "SEGGER Microcontroller GmbH"),
}


def read_smart_configurator(root: Path) -> List[Declaration]:
    """The FIT modules (and other software components) a ``*.scfg`` selects.

    Smart Configurator, the RX and RL78 counterpart of the FSP configurator, keeps
    the selected modules in the project's ``.scfg``, each with its release
    (``<component display="r_bsp" version="5.52">``), and generates their sources
    into ``src/smc_gen/<module>``. A project that links its sources in from elsewhere
    (Renesas's own kits do, through ``.project`` path variables) has the generated
    tree where that link points.
    """
    root = Path(root).resolve()
    out: List[Declaration] = []
    for here, files in _walk(root, 8):
        for name in sorted(f for f in files if f.endswith(".scfg")):
            out.extend(_read_scfg(root, here, here / name))
    return out


def _smc_dirs(project: Path) -> List[Path]:
    """Where this project's generated Smart Configurator sources are."""
    from .build.projects import _eclipse_location
    found = [project / "src" / SMC_GENERATED]
    dot_project = project / ".project"
    if dot_project.is_file():
        try:
            tree = ElementTree.fromstring(_read(dot_project))
        except (ElementTree.ParseError, OSError):
            tree = None
        if tree is not None:
            variables = {(v.findtext("name") or "").strip(): (v.findtext("value") or "").strip()
                         for v in tree.iter("variable")}
            for link in tree.iter("link"):
                location = link.findtext("location") or link.findtext("locationURI") or ""
                if not location.rstrip("/").endswith(SMC_GENERATED):
                    continue
                path = _eclipse_location(location, project, variables)
                if path is not None:
                    found.append(path)
    seen: List[Path] = []
    for path in found:
        try:
            path = path.resolve()
        except OSError:
            continue
        if path.is_dir() and path not in seen:
            seen.append(path)
    return seen


def _read_scfg(root: Path, project: Path, path: Path) -> List[Declaration]:
    try:
        tree = ElementTree.fromstring(_read(path))
    except (ElementTree.ParseError, OSError):
        return []
    if tree.tag != "smc":
        return []
    rel = path.relative_to(root).as_posix()
    generated = _smc_dirs(project)
    out: Dict[str, Declaration] = {}
    for comp in tree.iter("component"):
        module = (comp.get("display") or "").strip()
        version = (comp.get("version") or "").strip() or None
        if not module or module in out:
            continue
        where = next((g / module for g in generated if (g / module).is_dir()), None)
        wrapped = _WRAPPED.get(module)
        if wrapped:
            name, supplier = wrapped
            what = (f"{name} through Renesas's {module} module {version or ''}".rstrip()
                    + "; the version is the module's, which names the "
                      f"{name} release it carries but is not that release's own number")
        else:
            name, supplier = module, SUPPLIER_RENESAS
            what = f"Renesas FIT module {module}" + (f" {version}" if version else "")
        out[module] = Declaration(
            ecosystem=ECOSYSTEM_RENESAS_SMC, name=name, directory=where or project,
            source=rel, version=version, version_is_upstream=False,
            supplier=supplier, display_name=name if wrapped else module,
            manifest_only=where is None,
            description=(f"Smart Configurator {rel} selects {what}"
                         + ("" if where else "; its sources are not generated in this tree")))
    return list(out.values())
