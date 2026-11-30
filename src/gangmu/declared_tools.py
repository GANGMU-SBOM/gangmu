"""What the big MCU vendors' configuration tools record about the SDK a project uses.

Each vendor's configurator writes, beside the project, which SDK release it generated
the code from. That release is the component reviewers ask about first, and the one
whose advisories apply; it is read, nothing is fetched:

STM32CubeMX ``*.ioc``
    ``ProjectManager.FirmwarePackage=STM32Cube FW_F4 V1.18.0``, and the middleware it
    enabled (``Mcu.IPn=FREERTOS``, ``FATFS``, ``LWIP``...). Middleware is reported only
    while its sources are not generated in the tree: once they are, the rules read the
    release from the code.
TI SysConfig ``*.syscfg``
    ``@cliArgs ... --product "simplelink_cc13xx_cc26xx_sdk@6.40.00.13"`` (SimpleLink,
    MSPM0, mmWave...).
Silicon Labs ``*.slcp``
    ``sdk: {id: simplicity_sdk, version: 2025.6.2}`` (also ``gecko_sdk``).
Infineon ModusToolbox ``deps/*.mtb`` and ``libs/*.mtb``
    ``https://github.com/Infineon/mtb-pdl-cat1#release-v3.4.0#$$ASSET_REPO$$/...``:
    every library with the tag it is pinned to.
NXP MCUXpresso SDK ``*manifest*.xml``
    ``<ksdk version="2.14.0">``.
Microchip / Atmel Studio ``*.cproj``
    ``<AsfVersion>3.1.3</AsfVersion>`` with an ``<AsfFrameworkConfig>``: the Atmel
    Software Framework release the project uses.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from xml.etree import ElementTree

from .declared import Declaration
from .declared_build import _read, _walk

ECOSYSTEM_VENDOR_TOOL = "vendor-tool"

_IOC_PACKAGE = re.compile(r"^ProjectManager\.FirmwarePackage=STM32Cube\s+FW_(\w+)\s+V([\d.]+)",
                          re.M)
_IOC_IP = re.compile(r"^Mcu\.IP\d+=(\w+)\s*$", re.M)
# CubeMX IP name -> (component, the folder its generated sources go to)
_CUBE_MIDDLEWARE: Dict[str, Tuple[str, str]] = {
    "FREERTOS": ("FreeRTOS-Kernel", "Middlewares/Third_Party/FreeRTOS"),
    "FATFS": ("FatFs", "Middlewares/Third_Party/FatFs"),
    "LWIP": ("lwIP", "Middlewares/Third_Party/LwIP"),
    "MBEDTLS": ("Mbed TLS", "Middlewares/Third_Party/mbedTLS"),
    "LIBJPEG": ("libjpeg", "Middlewares/Third_Party/LibJPEG"),
    "USB_DEVICE": ("STM32 USB Device Library", "Middlewares/ST/STM32_USB_Device_Library"),
    "USB_HOST": ("STM32 USB Host Library", "Middlewares/ST/STM32_USB_Host_Library"),
    "THREADX": ("Eclipse ThreadX (Azure RTOS ThreadX)", "Middlewares/ST/threadx"),
    "NETXDUO": ("Eclipse ThreadX NetX Duo (Azure RTOS NetX Duo)", "Middlewares/ST/netxduo"),
    "FILEX": ("Eclipse ThreadX FileX (Azure RTOS FileX)", "Middlewares/ST/filex"),
    "USBX": ("Eclipse ThreadX USBX (Azure RTOS USBX)", "Middlewares/ST/usbx"),
}
_SYSCFG_PRODUCT = re.compile(r'--product\s+"(?:[^"]*/)?([A-Za-z0-9_.-]+)@([\d.]+)"')
_SLCP_SDK = re.compile(r"^sdk:\s*(?:\{[^}]*\bid:\s*(\w+)[^}]*\bversion:\s*\"?([\w.]+)|"
                       r"\n(?:[ \t]+.*\n)*?[ \t]+id:\s*(\w+)\s*\n(?:[ \t]+.*\n)*?[ \t]+"
                       r"version:\s*\"?([\w.]+))", re.M)
_MTB_LINE = re.compile(r"^\s*(https?://\S+?)(?:\.git)?#([^#\s]+)#", re.M)
_SDK_NAMES = {
    "simplicity_sdk": "Silicon Labs Simplicity SDK",
    "gecko_sdk": "Silicon Labs Gecko SDK",
}


def read_vendor_tools(root: Path) -> List[Declaration]:
    root = Path(root).resolve()
    out: List[Declaration] = []
    for here, files in _walk(root, 8):
        for fname in sorted(files):
            path = here / fname
            low = fname.lower()
            try:
                if low.endswith(".ioc"):
                    out.extend(_cubemx(root, here, path))
                elif low.endswith(".syscfg"):
                    out.extend(_sysconfig(root, here, path))
                elif low.endswith(".slcp"):
                    out.extend(_slcp(root, here, path))
                elif low.endswith(".mtb") and here.name in ("deps", "libs"):
                    out.extend(_mtb(root, here, path))
                elif low.endswith(".xml") and "manifest" in low:
                    out.extend(_mcux_manifest(root, here, path))
                elif low.endswith(".cproj"):
                    out.extend(_asf(root, here, path))
            except (OSError, ElementTree.ParseError, UnicodeDecodeError):
                continue
    return _unique(out)


def _decl(root: Path, path: Path, where: Path, name: str, version: Optional[str],
          supplier: str, description: str, upstream: bool = True,
          url: Optional[str] = None, present: Optional[Path] = None) -> Declaration:
    rel = path.relative_to(root).as_posix()
    return Declaration(
        ecosystem=ECOSYSTEM_VENDOR_TOOL, name=name, directory=present or where, source=rel,
        version=version, version_is_upstream=upstream, supplier=supplier,
        display_name=name, upstream_url=url, manifest_only=present is None,
        description=description.format(rel=rel))


def _cubemx(root: Path, here: Path, path: Path) -> List[Declaration]:
    text = _read(path)
    m = _IOC_PACKAGE.search(text)
    out: List[Declaration] = []
    package = None
    if m:
        series, version = m.group(1), m.group(2)
        package = f"STM32Cube FW_{series} V{version}"
        out.append(_decl(root, path, here, f"STM32Cube{series}", version,
                         "STMicroelectronics",
                         "STM32CubeMX configuration {rel} generates code from "
                         f"{package}: its HAL, LL and CMSIS device files belong to this "
                         "release", url="https://github.com/STMicroelectronics"))
    for ip in sorted(set(_IOC_IP.findall(text))):
        entry = _CUBE_MIDDLEWARE.get(ip)
        if entry is None:
            continue
        name, folder = entry
        if (here / folder).is_dir():
            continue                     # generated: the rules read it from the code
        out.append(_decl(root, path, here, name, None, "",
                         "STM32CubeMX configuration {rel} enables " + name
                         + (f", in the release {package} ships" if package else "")
                         + "; its sources are not generated in this tree",
                         upstream=False))
    return out


def _sysconfig(root: Path, here: Path, path: Path) -> List[Declaration]:
    head = _read(path)[:4096]
    out = []
    for product, version in sorted(set(_SYSCFG_PRODUCT.findall(head))):
        out.append(_decl(root, path, here, f"TI {product}", version, "Texas Instruments",
                         "TI SysConfig file {rel} is written for " + f"{product} {version}"
                         "; the TI drivers and configuration it generates belong to it",
                         url="https://www.ti.com"))
    return out


def _slcp(root: Path, here: Path, path: Path) -> List[Declaration]:
    m = _SLCP_SDK.search(_read(path))
    if not m:
        return []
    sdk, version = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
    name = _SDK_NAMES.get(sdk, f"Silicon Labs {sdk}")
    return [_decl(root, path, here, name, version, "Silicon Laboratories",
                  "Simplicity Studio project {rel} is built with " + f"{name} {version}",
                  url="https://github.com/SiliconLabs")]


def _mtb(root: Path, here: Path, path: Path) -> List[Declaration]:
    out = []
    for url, ref in _MTB_LINE.findall(_read(path)):
        name = url.rstrip("/").rsplit("/", 1)[-1]
        if name.endswith(".git"):
            name = name[:-4]
        number = re.sub(r"^(?:release-)?v(?=\d)", "", ref)
        upstream = bool(re.fullmatch(r"\d+(?:\.\d+)+", number))
        version = number if upstream else ref         # a branch tag stays as written
        app = here.parent
        present = next((p for p in (app / "libs" / name, app / name) if p.is_dir()), None)
        out.append(_decl(root, path, app, name, version, "",
                         "ModusToolbox manifest {rel} pins " + f"{name} at {ref}"
                         + ("" if upstream else "; the tag is not an upstream release "
                            "number (a vendor branch of the project)"),
                         upstream=upstream, url=url, present=present))
    return out


def _mcux_manifest(root: Path, here: Path, path: Path) -> List[Declaration]:
    tree = ElementTree.fromstring(_read(path))
    ksdk = tree.find(".//ksdk")
    if ksdk is None or not ksdk.get("version"):
        return []
    version = ksdk.get("version")
    sdk_root = here if any((here / d).is_dir() for d in ("devices", "middleware")) else None
    return [_decl(root, path, here, "NXP MCUXpresso SDK", version, "NXP Semiconductors",
                  "MCUXpresso SDK manifest {rel} states MCUXpresso SDK " + f"{version}",
                  url="https://github.com/nxp-mcuxpresso", present=sdk_root)]


def _asf(root: Path, here: Path, path: Path) -> List[Declaration]:
    text = _read(path)
    if "AsfFrameworkConfig" not in text:
        return []
    m = re.search(r"<AsfVersion>([\d.]+)</AsfVersion>", text)
    if not m:
        return []
    present = next((p for p in (here / "src" / "ASF", here / "ASF") if p.is_dir()), None)
    return [_decl(root, path, here, "Atmel Software Framework", m.group(1), "Microchip",
                  "Microchip Studio project {rel} uses Atmel Software Framework "
                  + m.group(1), url="https://github.com/avrxml/asf", present=present)]


def _unique(found: List[Declaration]) -> List[Declaration]:
    seen: Dict[Tuple[str, Optional[str], Optional[Path]], Declaration] = {}
    for d in found:
        seen.setdefault((d.name, d.version, d.directory), d)
    return list(seen.values())
