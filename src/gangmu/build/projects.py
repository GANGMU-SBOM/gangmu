"""IDE project files as a source of build facts.

``compile_commands.json`` covers everything built with CMake -- ESP-IDF, Zephyr,
nRF Connect SDK -- but a large part of the embedded world never touches CMake.
IAR Embedded Workbench, Keil MDK and TI Code Composer keep the file list in
their own project XML, and those projects are exactly the ones whose SBOMs are
hardest to produce today.

Each parser answers one question: **which source files does this project
actually build?** Not which files exist on disk -- a project routinely carries
four ports of a driver and compiles one, and per-configuration exclusions are
how that is expressed. A parser that ignored them would over-report, which is
the failure these build facts exist to prevent.

None of these formats records object-file paths, so a project parsed this way
yields compiled sources with no link map. The scan says so rather than implying
the linker was consulted.
"""

from __future__ import annotations

import fnmatch
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import unquote

from .compile_db import CompileDB, CompileEntry

# IAR and Keil both use $VAR$ / %VAR% style placeholders for well-known roots.
_IAR_VAR = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)\$")
_SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".s", ".asm"}


@dataclass
class ProjectParse:
    kind: str
    project: Path
    configuration: Optional[str] = None
    sources: List[Path] = field(default_factory=list)
    excluded: List[Path] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def to_compile_db(self) -> CompileDB:
        db = CompileDB(path=self.project)
        root = self.project.parent
        suffix = ".obj" if self.kind == "ccs" else ".o"
        for source in self.sources:
            # No project format records object paths, but IAR, Keil and CCS name
            # an object after its source, which is what a link map lists. The
            # name is what lets --link-map apply to an IDE project.
            output = Path(source.stem + suffix)
            db.entries.append(CompileEntry(source=source, directory=root,
                                           output=output, arguments=[]))
        return db


def _resolve(raw: str, project_dir: Path, variables: Dict[str, str]) -> Optional[Path]:
    text = raw.strip().replace("\\", "/")
    if not text:
        return None
    # $PROJ_DIR$ becomes this path; a relative one would be joined to the
    # project directory a second time below and every source would go missing.
    project_dir = Path(project_dir).resolve()

    def sub(match: re.Match) -> str:
        name = match.group(1)
        if name in variables:
            return variables[name]
        if name in ("PROJ_DIR", "ProjectDir", "PROJECT_DIR"):
            return str(project_dir)
        return match.group(0)

    text = _IAR_VAR.sub(sub, text)
    if "$" in text:          # an unresolved toolchain variable: not our source
        return None
    path = Path(text)
    if not path.is_absolute():
        path = project_dir / path
    try:
        return path.resolve()
    except OSError:
        return path


def parse_iar_ewp(path: Path, configuration: Optional[str] = None,
                  variables: Optional[Dict[str, str]] = None) -> ProjectParse:
    """IAR Embedded Workbench ``.ewp``.

    Files live in nested ``<group>`` elements. A file carries
    ``<excluded><configuration>Debug</configuration></excluded>`` when it is not
    built in that configuration, which is how IAR projects express "four ports,
    one target".
    """
    path = Path(path)
    out = ProjectParse(kind="iar", project=path, configuration=configuration)
    root = ET.parse(path).getroot()
    project_dir = path.resolve().parent
    variables = dict(variables or {})

    configs = [c.findtext("name", "").strip()
               for c in root.findall("configuration")]
    if configuration is None and configs:
        configuration = configs[0]
        out.configuration = configuration
        if len(configs) > 1:
            out.notes.append(
                f"project has configurations {configs}; used '{configuration}'. "
                f"Pass --configuration to pick another.")

    def excluded_in(el: ET.Element) -> Set[str]:
        return {e.text.strip() for e in el.findall("excluded/configuration") if e.text}

    def walk(el: ET.Element, group_excluded: bool) -> None:
        for child in el:
            if child.tag == "group":
                # A whole group can be excluded from a configuration, and with it
                # every file and group nested in it.
                walk(child, group_excluded or bool(configuration
                                                   and configuration in excluded_in(child)))
            elif child.tag == "file":
                name = child.findtext("name")
                if not name:
                    continue
                resolved = _resolve(name, project_dir, variables)
                if resolved is None or resolved.suffix.lower() not in _SOURCE_SUFFIXES:
                    continue
                if group_excluded or (configuration and configuration in excluded_in(child)):
                    out.excluded.append(resolved)
                else:
                    out.sources.append(resolved)

    walk(root, False)
    return out


def parse_keil_uvprojx(path: Path, target: Optional[str] = None) -> ProjectParse:
    """Keil MDK ``.uvprojx`` / ``.uvproj``.

    ``<IncludeInBuild>0</IncludeInBuild>`` on a file's ``<FileOption>`` is Keil's
    way of excluding it from a target.
    """
    path = Path(path)
    out = ProjectParse(kind="keil", project=path, configuration=target)
    root = ET.parse(path).getroot()
    project_dir = path.resolve().parent

    targets = [t.findtext("TargetName", "").strip() for t in root.iter("Target")]
    if target is None and targets:
        target = targets[0]
        out.configuration = target
        if len(targets) > 1:
            out.notes.append(
                f"project has targets {targets}; used '{target}'. "
                f"Pass --configuration to pick another.")

    for target_el in root.iter("Target"):
        name = (target_el.findtext("TargetName") or "").strip()
        if target and name != target:
            continue
        for group in target_el.iter("Group"):
            # IncludeInBuild is 0 (excluded), 1 (built) or 2 (as its group): a group
            # left out of the target takes every file that does not say otherwise.
            group_flag = (group.findtext("GroupOption/CommonProperty/IncludeInBuild")
                          or "").strip()
            for file_el in group.iter("File"):
                raw = file_el.findtext("FilePath")
                if not raw:
                    continue
                resolved = _resolve(raw, project_dir, {})
                if resolved is None or resolved.suffix.lower() not in _SOURCE_SUFFIXES:
                    continue
                flag = (file_el.findtext(".//IncludeInBuild") or "").strip()
                if flag in ("", "2"):
                    flag = group_flag
                if flag == "0":
                    out.excluded.append(resolved)
                else:
                    out.sources.append(resolved)
    return out


def parse_ccs_project(path: Path, configuration: Optional[str] = None) -> ProjectParse:
    """TI Code Composer Studio / Eclipse CDT.

    CDT does not list files: it lists *source folders* plus exclusion patterns,
    so the file set has to be walked. ``.project`` additionally carries linked
    resources, which is how CCS pulls a vendor SDK in from outside the project
    directory -- miss those and the SBOM loses the SDK entirely.
    """
    path = Path(path)
    project_dir = path.resolve().parent if path.is_file() else path.resolve()
    out = ProjectParse(kind="ccs", project=path, configuration=configuration)

    # Each source root with the path it has inside the project: the project directory
    # itself, and every linked folder under its link name. CDT's exclusions are
    # written against those project paths (``NetLib/eth_driver_MII.c`` for a file of
    # the folder linked as ``NetLib``), not against the folder's location on disk.
    roots: List[Tuple[Path, str]] = [(project_dir, "")]
    linked_files: List[Tuple[Path, str]] = []
    dot_project = project_dir / ".project"
    if dot_project.is_file():
        try:
            tree = ET.parse(dot_project).getroot()
            variables = {(v.findtext("name") or "").strip(): (v.findtext("value") or "").strip()
                         for v in tree.iter("variable")}
            unresolved: Set[str] = set()
            for link in tree.iter("link"):
                location = link.findtext("location") or link.findtext("locationURI")
                if not location:
                    continue
                name = (link.findtext("name") or "").strip().strip("/")
                resolved = _eclipse_location(location, project_dir, variables)
                if resolved is None:
                    if not location.strip().startswith("virtual:"):
                        unresolved.add(location.strip().split("/", 1)[0])
                    continue
                resolved = _resolve(str(resolved), project_dir, {})
                if resolved and resolved.is_dir():
                    roots.append((resolved, name))
                elif resolved and resolved.suffix.lower() in _SOURCE_SUFFIXES:
                    linked_files.append((resolved, name or resolved.name))
            if unresolved:
                out.notes.append(
                    "linked resources under undefined path variable(s) were left out: "
                    + ", ".join(sorted(unresolved)))
        except ET.ParseError as exc:
            out.notes.append(f".project is not valid XML: {exc}")

    excludes: List[str] = []
    cproject = project_dir / ".cproject"
    if cproject.is_file():
        try:
            tree = ET.parse(cproject).getroot()
            for conf in tree.iter("configuration"):
                name = (conf.get("name") or "").strip()
                if configuration and name != configuration:
                    continue
                if not configuration and out.configuration is not None:
                    break               # the first configuration is the default one
                if out.configuration is None and name:
                    out.configuration = name
                for entry in conf.iter("entry"):
                    excluding = entry.get("excluding")
                    if not excluding or entry.get("kind") not in (None, "sourcePath"):
                        continue
                    folder = (entry.get("name") or "").strip().strip("/")
                    excludes.extend(f"{folder}/{p}" if folder else p
                                    for p in excluding.split("|") if p)
        except ET.ParseError as exc:
            out.notes.append(f".cproject is not valid XML: {exc}")
    excluded = _cdt_exclusions(excludes)

    seen: Set[Path] = set()

    def take(candidate: Path, project_path: str) -> None:
        resolved = candidate.resolve()
        if excluded(project_path):
            out.excluded.append(resolved)
        elif resolved not in seen:
            seen.add(resolved)
            out.sources.append(resolved)

    for candidate, project_path in linked_files:
        take(candidate, project_path)
    for base, prefix in roots:
        for candidate in sorted(base.rglob("*")):
            if candidate.suffix.lower() not in _SOURCE_SUFFIXES or not candidate.is_file():
                continue
            try:
                rel = candidate.relative_to(base).as_posix()
            except ValueError:
                continue
            take(candidate, f"{prefix}/{rel}" if prefix else rel)
    return out


def _cdt_exclusions(patterns: List[str]) -> Callable[[str], bool]:
    """Whether a project path is excluded from the build by CDT's ``excluding``.

    A pattern names a file or a folder (everything under it is excluded) by its path in
    the project, and may use ``*``, ``?`` and ``**`` as Ant-style wildcards.
    """
    plain: List[str] = []
    rx: List[str] = []
    for raw in patterns:
        pat = raw.strip().strip("/")
        if not pat:
            continue
        if any(c in pat for c in "*?"):
            body = ""
            i = 0
            while i < len(pat):
                if pat.startswith("**/", i):
                    body += "(?:[^/]+/)*"
                    i += 3
                elif pat.startswith("**", i):
                    body += ".*"
                    i += 2
                elif pat[i] == "*":
                    body += "[^/]*"
                    i += 1
                elif pat[i] == "?":
                    body += "[^/]"
                    i += 1
                else:
                    body += re.escape(pat[i])
                    i += 1
            rx.append(body)
        else:
            plain.append(pat)
    compiled = re.compile("(?:" + "|".join(rx) + r")(?:/.*)?\Z") if rx else None

    def excluded(path: str) -> bool:
        if any(path == p or path.startswith(p + "/") for p in plain):
            return True
        return bool(compiled and compiled.match(path))
    return excluded


# Eclipse CDT (CCS, e2 studio, MCUXpresso, STM32CubeIDE) writes linked-resource
# locations relative to the project with PARENT-<n>-PROJECT_LOC or through path
# variables. Vendor SDKs are almost always linked in this way, so a parser that
# skipped these would lose the entire SDK from the SBOM.
_ECLIPSE_REF = re.compile(r"\$\{([^}]+)\}")
_ECLIPSE_PARENT_VAR = re.compile(r"^PARENT-(\d+)-(.+)$")


def _eclipse_location(raw: str, project_dir: Path, variables: Dict[str, str],
                      depth: int = 0) -> Optional[Path]:
    """A linked resource's location as a path, or None when it cannot be known.

    Eclipse writes ``<location>`` as a path and ``<locationURI>`` as a URI whose first
    segment may name a path variable: ``AWS_ROOT/libraries/x.c``. A variable is
    defined in the ``.project``'s ``<variableList>``, its value URL-encoded and
    built from other variables (``$%7BPARENT-5-PROJECT_LOC%7D/vendors``). The
    built-in ``PROJECT_LOC`` and ``PARENT_LOC`` are the project's directory and its
    parent; ``PARENT-<n>-<VAR>`` is ``<VAR>`` with *n* directories taken off. A
    workspace variable defined outside the project cannot be known here.
    """
    if depth > 16:
        return None                       # a cycle of variables
    text = unquote(raw.strip()).replace("\\", "/")
    if not text or text.startswith("virtual:"):
        return None
    if text.startswith("file:"):
        return Path("/" + text[5:].lstrip("/"))

    def var(name: str) -> Optional[Path]:
        name = name.strip()
        if name == "PROJECT_LOC":
            return project_dir
        if name == "PARENT_LOC":
            return project_dir.parent
        parent = _ECLIPSE_PARENT_VAR.match(name)
        if parent:
            base = var(parent.group(2))
            if base is None:
                return None
            for _ in range(int(parent.group(1))):
                base = base.parent
            return base
        if name in variables:
            return _eclipse_location(variables[name], project_dir, variables, depth + 1)
        return None

    missing = False

    def expand(match: re.Match) -> str:
        nonlocal missing
        found = var(match.group(1))
        if found is None:
            missing = True
            return match.group(0)
        return found.as_posix()

    text = _ECLIPSE_REF.sub(expand, text)
    if missing:
        return None
    if Path(text).is_absolute():
        return Path(text)
    head, _, rest = text.partition("/")
    base = var(head)
    if base is not None:
        return base / rest if rest else base
    if head in variables or _ECLIPSE_PARENT_VAR.match(head) or head.isupper():
        return None                       # a variable, but not one defined here
    return project_dir / text



def parse_cdk_project(path: Path, configuration: Optional[str] = None) -> ProjectParse:
    """T-Head (XuanTie) CDK / 剑池 CDK ``.cdkproj``.

    Every file is listed, by its path relative to the project, under nested
    ``<VirtualDirectory>`` elements. ``$(ProjectPath)`` is the project's directory.
    """
    path = Path(path)
    out = ProjectParse(kind="cdk", project=path, configuration=configuration)
    root = ET.parse(path).getroot()
    project_dir = path.resolve().parent
    configs = [(c.get("Name") or "").strip() for c in root.iter("BuildConfig")]
    if out.configuration is None and configs and configs[0]:
        out.configuration = configs[0]
    for file_el in root.iter("File"):
        raw = (file_el.get("Name") or "").replace("$(ProjectPath)", str(project_dir))
        resolved = _resolve(raw, project_dir, {}) if raw else None
        if resolved is None or resolved.suffix.lower() not in _SOURCE_SUFFIXES:
            continue
        option = file_el.find("FileOption")
        text = ET.tostring(option, encoding="unicode") if option is not None else ""
        if re.search(r"<(?:Exclude\w*|BuildExclude\w*)>\s*(?:yes|true|1)\s*<", text, re.I):
            out.excluded.append(resolved)
        else:
            out.sources.append(resolved)
    return out


def parse_emproject(path: Path, configuration: Optional[str] = None) -> ProjectParse:
    """SEGGER Embedded Studio ``.emProject``.

    Files are listed as ``<file file_name="...">`` relative to the project, or picked
    up by a dynamic ``<folder path=... recurse=... filter=...>``. A file or folder is
    left out of a configuration by ``build_exclude_from_build="Yes"`` on its own
    ``<configuration Name=...>`` child (``Common`` applies to every configuration).
    """
    path = Path(path)
    out = ProjectParse(kind="ses", project=path, configuration=configuration)
    root = ET.parse(path).getroot()
    project_dir = path.resolve().parent
    names = [(c.get("Name") or "").strip() for c in root.iter("configuration")
             if c.get("Name") and c.get("Name") != "Common"
             and c.get("build_exclude_from_build") is None]
    if configuration is None:
        configuration = next((n for n in names if "debug" in n.lower()), names[0] if names
                             else None)
        out.configuration = configuration
    macros = {"ProjectDir": str(project_dir), "SolutionDir": str(project_dir)}

    def location(raw: str) -> Optional[Path]:
        text = re.sub(r"\$\((\w+)\)",
                      lambda m: macros.get(m.group(1), m.group(0)), raw)
        return None if "$(" in text else _resolve(text, project_dir, {})

    def excluded_here(el: ET.Element, inherited: bool) -> bool:
        for conf in el.findall("configuration"):
            name = conf.get("Name") or ""
            if name in ("Common", configuration) and conf.get("build_exclude_from_build"):
                inherited = conf.get("build_exclude_from_build", "").lower() == "yes"
        return inherited

    def take(resolved: Optional[Path], excluded: bool) -> None:
        if resolved is None or resolved.suffix.lower() not in _SOURCE_SUFFIXES:
            return
        (out.excluded if excluded else out.sources).append(resolved)

    def walk(el: ET.Element, excluded: bool) -> None:
        for child in el:
            if child.tag == "folder":
                here = excluded_here(child, excluded)
                if child.get("path"):
                    base = location(child.get("path") or "")
                    patterns = [f.strip() for f in (child.get("filter") or "*").split(";")
                                if f.strip()]
                    skip = [f.strip() for f in (child.get("exclude") or "").split(";")
                            if f.strip()]
                    if base is not None and base.is_dir():
                        found = (base.rglob("*") if (child.get("recurse") or "").lower()
                                 == "yes" else base.glob("*"))
                        for candidate in sorted(found):
                            if candidate.is_file() and any(
                                    fnmatch.fnmatch(candidate.name, p) for p in patterns) \
                                    and not any(fnmatch.fnmatch(candidate.name, p)
                                                for p in skip):
                                take(candidate.resolve(), here)
                walk(child, here)
            elif child.tag == "file":
                take(location(child.get("file_name") or ""), excluded_here(child, excluded))
            elif child.tag == "project":
                walk(child, excluded)

    walk(root, False)
    return out


def parse_cs_plus(path: Path, configuration: Optional[str] = None) -> ProjectParse:
    """Renesas CS+ ``.mtpj``.

    Each file is an ``<Instance>`` of ``<Type>File</Type>`` with a ``<RelativePath>``.
    The build tool's instance numbers the sources (``SourceItemGuidN``) and records,
    per build mode, whether each is built (``SourceItemN-BuildingTarget-M``).
    """
    import base64
    path = Path(path)
    out = ProjectParse(kind="cs+", project=path, configuration=configuration)
    root = ET.parse(path).getroot()
    project_dir = path.resolve().parent
    files: Dict[str, Path] = {}
    for inst in root.iter("Instance"):
        if (inst.findtext("Type") or "").strip() == "File":
            raw = inst.findtext("RelativePath")
            resolved = _resolve(raw, project_dir, {}) if raw else None
            if resolved is not None and resolved.suffix.lower() in _SOURCE_SUFFIXES:
                files[inst.get("Guid") or ""] = resolved
    not_built: Set[str] = set()
    for inst in root.iter("Instance"):
        items = {el.tag[len("SourceItemGuid"):]: (el.text or "").strip()
                 for el in inst if el.tag.startswith("SourceItemGuid")}
        if not items:
            continue
        modes = []
        for el in inst:
            if re.fullmatch(r"BuildMode\d+", el.tag):
                try:
                    modes.append(base64.b64decode(el.text or "").decode("utf-16-le"))
                except (ValueError, UnicodeDecodeError):
                    modes.append("")
        current = configuration or (inst.findtext("CurrentBuildMode") or "").strip()
        if out.configuration is None and current:
            out.configuration = current
        mode = modes.index(current) if current in modes else 0
        flags = {}
        for other in root.iter("Instance"):
            for el in other:
                m = re.fullmatch(r"SourceItem(\d+)-BuildingTarget-(\d+)", el.tag)
                if m and int(m.group(2)) == mode:
                    flags[m.group(1)] = (el.text or "").strip().lower()
        not_built |= {guid for n, guid in items.items() if flags.get(n) == "false"}
    for guid, resolved in files.items():
        (out.excluded if guid in not_built else out.sources).append(resolved)
    return out


def parse_workspace(path: Path, configuration: Optional[str] = None) -> ProjectParse:
    """A Keil ``.uvmpw`` or IAR ``.eww`` workspace: every project it lists, together.

    A workspace groups the images of one product (a bootloader and its application,
    the cores of a dual-core part), so the SBOM is that of all of them.
    """
    path = Path(path)
    root = ET.parse(path).getroot()
    base = path.resolve().parent
    listed = [t.strip() for t in
              [e.text or "" for e in root.iter("PathAndName")]   # Keil
              + [e.text or "" for e in root.iter("path")]]       # IAR ($WS_DIR$\x.ewp)
    out = ProjectParse(kind="workspace", project=path, configuration=configuration)
    for raw in listed:
        member = _resolve(raw, base, {"WS_DIR": str(base)}) if raw else None
        if member is None or not member.is_file():
            if raw:
                out.notes.append(f"workspace member {raw} is not on disk")
            continue
        parsed = _parse_project(member, configuration)
        out.sources.extend(s for s in parsed.sources if s not in out.sources)
        out.excluded.extend(parsed.excluded)
        out.notes.extend(f"{member.name}: {n}" for n in parsed.notes)
        out.notes.append(f"{member.name} ({parsed.kind}"
                         + (f", {parsed.configuration}" if parsed.configuration else "")
                         + f"): {len(parsed.sources)} source(s)")
    return out



def parse_mplabx(path: Path, configuration: Optional[str] = None) -> ProjectParse:
    """Microchip MPLAB X ``nbproject/configurations.xml`` (a ``*.X`` project).

    Files are ``<itemPath>`` entries, relative to the ``*.X`` directory, in logical
    folders; a configuration leaves one out with ``<item path=... ex="true">``.
    """
    path = Path(path)
    if path.is_dir():
        path = path / "nbproject" / "configurations.xml"
    root = ET.parse(path).getroot()
    project_dir = path.resolve().parent.parent           # the *.X directory
    out = ProjectParse(kind="mplabx", project=path, configuration=configuration)
    confs = root.findall("./confs/conf")
    chosen = next((c for c in confs if c.get("name") == configuration), None) if \
        configuration else (confs[0] if confs else None)
    if chosen is not None:
        out.configuration = chosen.get("name")
    excluded = set()
    if chosen is not None:
        excluded = {(i.get("path") or "").replace("\\", "/") for i in chosen.iter("item")
                    if (i.get("ex") or "").lower() == "true"}
    for item in root.iter("itemPath"):
        raw = (item.text or "").strip()
        resolved = _resolve(raw, project_dir, {}) if raw else None
        if resolved is None or resolved.suffix.lower() not in _SOURCE_SUFFIXES:
            continue
        (out.excluded if raw.replace("\\", "/") in excluded else out.sources).append(resolved)
    return out


def parse_atmel_cproj(path: Path, configuration: Optional[str] = None) -> ProjectParse:
    """Microchip Studio / Atmel Studio ``.cproj`` (MSBuild).

    ``<Compile Include="...">`` names each file the project builds, relative to it.
    """
    path = Path(path)
    root = ET.parse(path).getroot()
    project_dir = path.resolve().parent
    out = ProjectParse(kind="microchip-studio", project=path, configuration=configuration)
    for el in root.iter():
        if el.tag.rsplit("}", 1)[-1] != "Compile":
            continue
        raw = el.get("Include") or ""
        resolved = _resolve(raw, project_dir, {}) if raw else None
        if resolved is not None and resolved.suffix.lower() in _SOURCE_SUFFIXES:
            out.sources.append(resolved)
    return out



# Green Hills assembly suffixes beside the usual ones (MIPS, PowerPC, Arm, V850/RH850).
_GHS_SOURCE_SUFFIXES = _SOURCE_SUFFIXES | {".mip", ".ppc", ".arm", ".800", ".850", ".asm"}
_GHS_ITEM = re.compile(r"^(?P<name>\S(?:.*?\S)?)\s*(?:\[(?P<type>[^\]]+)\])?\s*$")


def parse_ghs_gpj(path: Path, configuration: Optional[str] = None) -> ProjectParse:
    """Green Hills MULTI ``.gpj`` (gbuild).

    A line names a file or a sub-project (``tx.gpj [Library]``), optionally with its
    type in brackets; a line starting with ``-`` or ``:`` is an option, and an
    indented line an option of the item above. ``:sourceDir=`` sets the directory a
    project's file names are relative to. Sub-projects are read in turn.
    """
    path = Path(path)
    out = ProjectParse(kind="ghs", project=path, configuration=configuration)
    seen: Set[Path] = set()

    def read(gpj: Path, depth: int) -> None:
        gpj = gpj.resolve()
        if gpj in seen or depth > 8:
            return
        seen.add(gpj)
        try:
            lines = gpj.read_text(errors="replace").splitlines()
        except OSError:
            out.notes.append(f"sub-project {gpj.name} is not on disk")
            return
        source_dir = gpj.parent
        macros: Dict[str, str] = {}
        for raw in lines:
            line = raw.rstrip()
            text = line.strip()
            if not text or text.startswith("#"):
                continue
            if text.startswith("macro "):
                key, _, value = text[6:].partition("=")
                macros[key.strip()] = value.strip()
                continue
            if line[:1] in (" ", "\t") or text[0] in "-:" or text.startswith("primaryTarget"):
                if text.startswith(":sourceDir="):
                    directory = _ghs_expand(text.split("=", 1)[1].strip(), macros)
                    if directory is not None:
                        source_dir = (gpj.parent / directory).resolve()
                continue
            m = _GHS_ITEM.match(text)
            if not m:
                continue
            name = _ghs_expand(m.group("name"), macros)
            kind = (m.group("type") or "").strip().lower()
            if name is None or kind in ("text", "doc", "reference"):
                continue
            target = source_dir / name.replace("\\", "/")
            if target.suffix.lower() == ".gpj":
                read(target, depth + 1)
            elif target.suffix.lower() in _GHS_SOURCE_SUFFIXES:
                out.sources.append(target.resolve())

    read(path, 0)
    return out


def _ghs_expand(text: str, macros: Dict[str, str]) -> Optional[str]:
    """``$NAME``, ``${NAME}`` and ``$(NAME)`` from the project's ``macro`` lines; None
    when one is undefined here (a tools path, an environment variable)."""
    def sub(m: re.Match) -> str:
        return macros.get(m.group(1) or m.group(2) or m.group(3), m.group(0))
    out = re.sub(r"\$\{(\w+)\}|\$\((\w+)\)|\$(\w+)", sub, text)
    return None if "$" in out else out


PARSERS: Dict[str, Callable[..., ProjectParse]] = {
    ".ewp": parse_iar_ewp,
    ".uvprojx": parse_keil_uvprojx,
    ".uvproj": parse_keil_uvprojx,
    ".cproject": parse_ccs_project,
    ".project": parse_ccs_project,
    ".wvproj": parse_ccs_project,       # MounRiver Studio (WCH): an Eclipse CDT project
    ".cdkproj": parse_cdk_project,
    ".emproject": parse_emproject,
    ".mtpj": parse_cs_plus,
    ".cproj": parse_atmel_cproj,          # Microchip / Atmel Studio
    ".gpj": parse_ghs_gpj,                # Green Hills MULTI
    "configurations.xml": parse_mplabx,   # MPLAB X: nbproject/configurations.xml
    ".uvmpw": parse_workspace,
    ".eww": parse_workspace,
}


def parse_project(path: Path, configuration: Optional[str] = None) -> ProjectParse:
    parsed = _parse_project(path, configuration)
    _check_sources_exist(parsed)
    return parsed


def _check_sources_exist(parsed: ProjectParse) -> None:
    """An IDE project whose listed sources are all missing is a path problem,
    not an empty build: say so instead of producing an empty SBOM."""
    missing = [s for s in parsed.sources if not s.is_file()]
    if parsed.sources and len(missing) == len(parsed.sources):
        raise ValueError(
            f"none of the {len(parsed.sources)} source files listed in "
            f"{parsed.project.name} exist on disk (first: {missing[0]}); "
            f"check that the project is in the checkout it was written for")
    if missing:
        parsed.notes.append(
            f"{len(missing)} of {len(parsed.sources)} source files listed in "
            f"{parsed.project.name} do not exist on disk (first: {missing[0]})")


def _parse_project(path: Path, configuration: Optional[str] = None) -> ProjectParse:
    path = Path(path)
    if path.is_dir():
        for name in (".cproject", ".project"):
            if (path / name).is_file():
                return parse_ccs_project(path, configuration)
        if (path / "nbproject" / "configurations.xml").is_file():
            return parse_mplabx(path, configuration)
        for suffix in (".uvmpw", ".eww", ".ewp", ".uvprojx", ".uvproj", ".cdkproj",
                       ".emProject", ".mtpj", ".cproj", ".gpj"):
            found = sorted(path.glob(f"*{suffix}"))
            if found:
                return PARSERS[suffix.lower()](found[0], configuration)
        raise ValueError(f"no IDE project found in {path} (looked for Eclipse CDT, Keil, "
                         "IAR, CDK, SEGGER Embedded Studio, CS+, MPLAB X, Microchip "
                         "Studio and Green Hills projects)")
    # ``.cproject`` and ``.project`` are dot-files, so they have no suffix.
    parser = PARSERS.get(path.name.lower()) or PARSERS.get(path.suffix.lower())
    if parser is None:
        raise ValueError(
            f"unsupported project file: {path.name}. Supported: "
            f"{', '.join(sorted(PARSERS))}, or compile_commands.json")
    return parser(path, configuration)
