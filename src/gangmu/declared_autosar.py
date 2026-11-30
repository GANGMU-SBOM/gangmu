"""Automotive and aerospace basic software: AUTOSAR modules, and the RTOS an IDE targets.

An AUTOSAR ECU is built from basic-software modules (MCAL drivers, communication stack,
OS, memory stack...) delivered by several vendors, each module with its own release.
That inventory is what an automotive SBOM is asked for, and it is written down in a
standard place:

AUTOSAR ``*.arxml``
    every ``<BSW-IMPLEMENTATION>`` (the BSW module description each vendor ships)
    carries ``<SW-VERSION>``, ``<VENDOR-ID>`` and ``<AR-RELEASE-VERSION>``; the
    module it implements is named in its ``<BEHAVIOR-REF>``.
EB tresos ``plugin.xml``
    each module plugin's ``<module swVersionMajor= ... relVersionMajor= ...>``, with
    its layer (``categoryLayer``) and the vendor's copyright.
Vector DaVinci ``*.dpa``
    the MICROSAR delivery (``<SipId>``) the configuration was made for.
Wind River Workbench ``.wrproject``
    ``platform_name="vxworks-6.3"``: the VxWorks release the project targets.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from xml.etree import ElementTree

from .declared import Declaration
from .declared_build import _walk

ECOSYSTEM_AUTOSAR = "autosar"
ECOSYSTEM_RTOS = "rtos-platform"

# AUTOSAR vendor ids whose owner is certain; others are reported by number.
AUTOSAR_VENDORS = {30: "Vector Informatik", 17: "Infineon Technologies",
                   43: "NXP Semiconductors", 44: "Texas Instruments"}
_MAX_ARXML = 8 << 20
_SOURCE = (".c", ".s", ".S", ".asm")


def read_automotive(root: Path) -> List[Declaration]:
    root = Path(root).resolve()
    # One entry per module release: the plugin, its generated descriptions
    # and each example configuration describe the same module.
    out: Dict[Tuple[str, Optional[str]], Declaration] = {}
    for here, files in _walk(root, 10, keep_hidden=False):
        for fname in sorted(files):
            path = here / fname
            low = fname.lower()
            try:
                if low.endswith(".arxml"):
                    found = _bsw_implementations(root, path)
                elif low == "plugin.xml":
                    found = _tresos_plugin(root, path)
                elif low.endswith(".dpa"):
                    found = _davinci(root, path)
                else:
                    found = []
            except (OSError, ElementTree.ParseError, ValueError):
                continue
            for d in found:
                _keep(out, d)
        if ".wrproject" in files:
            for d in _wind_river(root, here / ".wrproject"):
                _keep(out, d)
    return list(out.values())


def _keep(out: Dict[Tuple[str, Optional[str]], Declaration], decl: Declaration) -> None:
    """The first description of a module release, unless a later one sits with the
    module's sources: that one says where the module is."""
    key = (decl.name, decl.version)
    held = out.get(key)
    if held is None or (held.manifest_only and not decl.manifest_only):
        out[key] = decl


def _strip_ns(tree: ElementTree.Element) -> None:
    for el in tree.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]


def _component_dir(path: Path) -> Path:
    """A module's description sits in its ``BSWMD`` (or similar) folder; the module is
    the folder around it."""
    here = path.parent
    if here.name.lower() in ("bswmd", "bswmd_arxml", "autosar", "arxml", "config"):
        return here.parent
    return here


def _has_sources(directory: Path) -> bool:
    try:
        return any(p.suffix in _SOURCE for p in directory.rglob("*") if p.is_file())
    except OSError:
        return False


def _bsw_implementations(root: Path, path: Path) -> List[Declaration]:
    if path.stat().st_size > _MAX_ARXML:
        return []
    text = path.read_text(errors="replace")
    if "<BSW-IMPLEMENTATION" not in text:
        return []
    tree = ElementTree.fromstring(text)
    _strip_ns(tree)
    rel = path.relative_to(root).as_posix()
    where = _component_dir(path)
    present = _has_sources(where)
    out = []
    for impl in tree.iter("BSW-IMPLEMENTATION"):
        version = (impl.findtext("SW-VERSION") or "").strip() or None
        if version and not re.fullmatch(r"\d+(?:\.\d+)*", version):
            continue                  # a generator's template ([!"$moduleSoftwareVer"!])
        vendor_id = (impl.findtext("VENDOR-ID") or "").strip()
        release = (impl.findtext("AR-RELEASE-VERSION") or "").strip()
        behaviour = (impl.findtext("BEHAVIOR-REF") or "").strip().split("/")
        # .../BswModuleDescriptions/<Module>/<Behaviour>
        module = behaviour[-2] if len(behaviour) >= 2 else (impl.findtext("SHORT-NAME") or "")
        module = re.sub(r"_Impl$", "", module.strip()) or "BSW module"
        vendor = AUTOSAR_VENDORS.get(int(vendor_id)) if vendor_id.isdigit() else None
        label = vendor or (f"AUTOSAR vendor {vendor_id}" if vendor_id else "")
        name = f"AUTOSAR {module}"
        out.append(Declaration(
            ecosystem=ECOSYSTEM_AUTOSAR, name=name, directory=where, source=rel,
            version=version, version_is_upstream=True, supplier=label or None,
            display_name=f"{name} ({label})" if label else name,
            manifest_only=not present,
            description=(f"AUTOSAR BSW module description {rel}: {module} "
                         f"{version or '(no version)'}"
                         + (f" from {label}" if label else "")
                         + (f", AUTOSAR {release}" if release else ""))))
    return out


def _tresos_plugin(root: Path, path: Path) -> List[Declaration]:
    text = path.read_text(errors="replace")
    if "swVersionMajor" not in text:
        return []
    tree = ElementTree.fromstring(text)
    rel = path.relative_to(root).as_posix()
    out = []
    for module in tree.iter("module"):
        parts = [module.get(f"swVersion{k}") for k in ("Major", "Minor", "Patch")]
        if not all(p and p.isdigit() for p in parts):
            continue
        version = ".".join(parts)          # type: ignore[arg-type]
        label = module.get("label") or module.get("id") or "module"
        release = ".".join(module.get(f"relVersion{k}") or "" for k in
                           ("Major", "Minor", "Patch")).strip(".")
        layer = module.get("categoryLayer") or ""
        vendor = _copyright_holder(module.get("copyright") or "")
        name = f"AUTOSAR {label}"
        out.append(Declaration(
            ecosystem=ECOSYSTEM_AUTOSAR, name=name, directory=path.parent, source=rel,
            version=version, version_is_upstream=True, supplier=vendor,
            display_name=f"{name} ({vendor})" if vendor else name, manifest_only=True,
            description=(f"EB tresos plugin {rel}: {label} {version}"
                         + (f" ({layer})" if layer else "")
                         + (f" from {vendor}" if vendor else "")
                         + (f", AUTOSAR {release}" if release else ""))))
    return out


def _copyright_holder(text: str) -> Optional[str]:
    m = re.search(r"(?:\(c\)|©|copyright)\s*(?:\d{4}(?:\s*-\s*\d{4})?,?\s*)?(.+)", text, re.I)
    return m.group(1).strip().rstrip(".") if m else None


def _davinci(root: Path, path: Path) -> List[Declaration]:
    tree = ElementTree.fromstring(path.read_text(errors="replace"))
    if tree.tag != "ProjectAssistant":
        return []
    rel = path.relative_to(root).as_posix()
    out = []
    for sip in tree.iter("SipId"):
        ident = (sip.text or "").strip()
        if not ident:
            continue
        out.append(Declaration(
            ecosystem=ECOSYSTEM_AUTOSAR, name=f"Vector MICROSAR SIP {ident}", version=ident,
            directory=path.parent, source=rel, version_is_upstream=False,
            supplier="Vector Informatik", display_name=f"Vector MICROSAR SIP {ident}",
            manifest_only=True,
            description=(f"DaVinci project {rel} is configured for the MICROSAR delivery "
                         f"(SIP) {ident}; its modules' own releases are in their BSW "
                         "module descriptions")))
    return out


def _wind_river(root: Path, path: Path) -> List[Declaration]:
    tree = ElementTree.fromstring(path.read_text(errors="replace"))
    props = tree.find("properties")
    if props is None:
        return []
    m = re.fullmatch(r"(?i)vxworks-(\d+(?:\.\d+)*)", (props.get("platform_name") or "").strip())
    if not m:
        return []
    rel = path.relative_to(root).as_posix()
    return [Declaration(
        ecosystem=ECOSYSTEM_RTOS, name="VxWorks", version=m.group(1),
        directory=path.parent, source=rel, version_is_upstream=True,
        supplier="Wind River Systems", display_name="Wind River VxWorks",
        cpe=f"cpe:2.3:o:windriver:vxworks:{m.group(1)}:*:*:*:*:*:*:*", manifest_only=True,
        description=(f"Wind River Workbench project {rel} targets VxWorks {m.group(1)}"
                     f" ({props.get('type') or 'project'})"))]
