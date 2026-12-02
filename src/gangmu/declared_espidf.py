"""What Espressif's own SBOM manifests say about the code ESP-IDF carries.

ESP-IDF is maintained with an SBOM tool of Espressif's (esp-idf-sbom), and the tree
carries its input, written by Espressif for each third-party component:

``sbom.yml`` beside a component (``components/wpa_supplicant/sbom.yml``)
    ``name``, ``version``, ``cpe`` (with ``{}`` where the version goes),
    ``supplier``, ``originator``, ``url``, ``description``.
``.gitmodules``
    ``sbom-version``, ``sbom-cpe``, ``sbom-supplier``, ``sbom-url``,
    ``sbom-description`` on a submodule, and ``sbom-cve-exclude-list``: CVEs
    Espressif states do not apply to that copy, with the reason.

These are the vendor's statements about its own tree, the most direct evidence
there is; where the rules identify the same code, the statement is attached to that
finding, and where they cannot (Espressif's wpa_supplicant differs from every
hostap release in a third of its functions) it is the component's entry.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional

import yaml

from .declared import Declaration
from .declared_build import _walk

ECOSYSTEM_ESPIDF = "esp-idf-sbom"
_SUBMODULE = re.compile(r'^\[submodule\s+"([^"]+)"\]\s*$')
_KEY = re.compile(r"^\s*([\w-]+)\s*=\s*(.*?)\s*$")


def read_espidf_sbom(root: Path) -> List[Declaration]:
    root = Path(root).resolve()
    out: Dict[Optional[Path], Declaration] = {}
    for here, files in _walk(root, 8, keep_hidden=False):
        for name in ("sbom.yml", "sbom.yaml"):
            if name in files:
                decl = _from_sbom_yml(root, here / name)
                if decl is not None:
                    out.setdefault(decl.directory, decl)
        if ".gitmodules" in files:
            for decl in _from_gitmodules(root, here / ".gitmodules"):
                out.setdefault(decl.directory, decl)
    return list(out.values())


def _party(text: Optional[str]) -> Optional[str]:
    """``Organization: Espressif Systems`` and ``Person: Ken MacKay`` name the party."""
    if not text:
        return None
    return re.sub(r"^(?:Organization|Person)\s*:\s*", "", str(text).strip()) or None


def _cpe(template: Optional[str], version: Optional[str]) -> Optional[str]:
    if not template or not str(template).startswith("cpe:2.3:"):
        return None
    template = str(template).strip()
    if "{}" in template:
        return template.replace("{}", version) if version else template.replace("{}", "*")
    return template


def _decl(root: Path, directory: Path, source: Path, name: str,
          version: Optional[str], cpe_template: Optional[str], supplier: Optional[str],
          originator: Optional[str], url: Optional[str], description: Optional[str],
          excluded: Optional[str] = None) -> Declaration:
    rel = source.relative_to(root).as_posix()
    if version and re.match(r"^[vV]\d", version):
        version = version[1:]               # Unity's v2.6.0-RC1
    # Espressif writes git-describe output for a copy between releases
    # (spiffs 0.2-255-g0dbb3f71c5f6): that names a commit, not a release.
    upstream = bool(version) and not re.search(r"-g[0-9a-f]{7,}$", version or "")
    summary = f"Espressif's SBOM manifest {rel} declares {name}"
    if version:
        summary += f" {version}"
    if originator:
        summary += f", originally by {originator}"
    if excluded:
        summary += f"; it states these CVEs do not apply to this copy: {excluded}"
    return Declaration(
        ecosystem=ECOSYSTEM_ESPIDF, name=name, directory=directory, source=rel,
        version=version, version_is_upstream=upstream,
        cpe=_cpe(cpe_template, version), supplier=supplier or originator,
        upstream_url=url, description=summary + (f" ({description})" if description else ""))


def _from_sbom_yml(root: Path, path: Path) -> Optional[Declaration]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, yaml.YAMLError):
        return None
    if not isinstance(data, dict):
        return None
    version = data.get("version")
    version = str(version).strip() if version not in (None, "") else None
    name = str(data.get("name") or "").strip()
    if not name:
        # Mbed TLS's manifest gives no name; its CPE says which product it is.
        cpe = str(data.get("cpe") or "")
        parts = cpe.split(":")
        name = parts[4].replace("_", " ") if len(parts) > 4 and parts[4] else path.parent.name
    if not version and not data.get("cpe"):
        return None
    return _decl(root, path.parent.resolve(), path, name, version, data.get("cpe"),
                 _party(data.get("supplier")), _party(data.get("originator")),
                 data.get("url"), data.get("description"))


def _from_gitmodules(root: Path, path: Path) -> List[Declaration]:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    sections: List[Dict[str, str]] = []
    for line in lines:
        if line.lstrip().startswith(("#", ";")):
            continue
        m = _SUBMODULE.match(line.strip())
        if m:
            sections.append({"": m.group(1)})
            continue
        k = _KEY.match(line)
        if k and sections:
            sections[-1][k.group(1).lower()] = k.group(2)
    out = []
    for sec in sections:
        if "sbom-version" not in sec and "sbom-cpe" not in sec:
            continue
        rel = sec.get("path")
        if not rel:
            continue
        directory = (path.parent / rel).resolve()
        if not directory.is_dir() or not any(directory.iterdir()):
            continue                        # not checked out: nothing of it is here
        url = sec.get("sbom-url") or sec.get("url")
        name = (url or rel).rstrip("/").rsplit("/", 1)[-1]
        name = re.sub(r"\.git$", "", name)
        out.append(_decl(root, directory, path, name, sec.get("sbom-version"),
                         sec.get("sbom-cpe"), _party(sec.get("sbom-supplier")), None,
                         sec.get("sbom-url"), sec.get("sbom-description"),
                         sec.get("sbom-cve-exclude-list")))
    return out
