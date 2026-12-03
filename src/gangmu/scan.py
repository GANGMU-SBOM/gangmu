"""Orchestration: source tree + rules (+ build facts) -> findings."""

from __future__ import annotations

import os
import re
import shutil
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .build.facts import BuildFacts
from .licenses import observe
from .core.globbing import matches_suffix
from .build.kconfig import KconfigValues, disabled_by
from .declared import Declaration, collect_declarations
from .binaries import collect_binaries, kernel_modules
from .discover import discover_roots, empty_submodules
from .analysis import AnalysisStore
from .fingerprint import DEFAULT_K, DEFAULT_WINDOW
from .match.engine import MatchEngine, PrintCache
from .match.loose import find_loose
from .match.relocate import relocate
from .model import Evidence, Finding, ScanResult, Technique
from .rules.loader import RuleBase
from .rules.resolve import resolve
from .rules.schema import Rule
from .vuln.version import compare
from .support import stamp as stamp_support
from .unknown import discover_unknown
from .core.cpe import escape_value, join_cpe, split_cpe

DECLARED_CONFIDENCE = 0.90
POSSIBLE_BELOW = 0.60       # the engine's "weak" band starts here


@dataclass
class ScanOptions:
    deep: bool = False
    min_confidence: float = 0.35
    possible_below: float = POSSIBLE_BELOW   # identity under this is "possible", not a component; 0 keeps all
    min_sources: int = 3
    jobs: int = 1
    cache_dir: Optional[Path] = None
    binaries: bool = True           # inventory prebuilt .a/.lib/.so and read their banners
    declared: bool = True           # read RT-Thread / OpenHarmony declarations
    licenses: bool = True           # read SPDX headers and LICENSE files of what is identified
    loose: bool = True              # identify components copied in as loose files among others
    unknown: bool = True            # report code that looks vendored and that no rule names
    support: Optional[List[Any]] = None     # support.Override entries from --support
    kconfig: Optional[KconfigValues] = None  # sdkconfig / .config: drop components it turns off
    filesystems: bool = True        # extract SquashFS file systems in images and scan them
    stats: Optional[Dict[str, int]] = None   # filled with work counters if given


def scan(root: Path, rulebase: RuleBase,
         build_facts: Optional[BuildFacts] = None,
         options: Optional[ScanOptions] = None) -> ScanResult:
    """Scan a tree, or a single file (a firmware image handed over on its own)."""
    options = options or ScanOptions()
    root = Path(root).resolve()
    if root.is_file():
        return _scan_file(root, rulebase, options)
    return _scan_tree(root, rulebase, build_facts, options, 0)


def _scan_tree(root: Path, rulebase: RuleBase, build_facts: Optional[BuildFacts],
               options: ScanOptions, depth: int) -> ScanResult:
    with AnalysisStore(root, *_store_params(rulebase), jobs=options.jobs,
                       cache_dir=options.cache_dir) as store:
        result = _scan(root, rulebase, build_facts, options, store)
        if options.stats is not None:
            options.stats.update(store.stats)
    if options.binaries and options.filesystems and depth < MAX_FS_DEPTH:
        _scan_filesystems(root, result, rulebase, options, depth)
    return result


def _scan_file(path: Path, rulebase: RuleBase, options: ScanOptions) -> ScanResult:
    """One file, scanned as a tree that holds only it: the file is linked (or copied,
    where a link cannot be made) into an empty temporary directory."""
    with tempfile.TemporaryDirectory(prefix="gangmu-file-") as tmp:
        target = Path(tmp) / path.name
        try:
            os.link(path, target)
        except OSError:
            shutil.copyfile(path, target)
        result = _scan_tree(Path(tmp), rulebase, None, options, 0)
    result.root = str(path)
    return result


MAX_FS_DEPTH = 3        # a NAND dump, its UBI image, a volume holding a SquashFS; no further


def _scan_filesystems(root: Path, result: ScanResult, rulebase: RuleBase,
                      options: ScanOptions, depth: int) -> None:
    """Extract the file systems inside the tree's firmware images and add what a scan of
    them finds to *result*, under paths that name the image (``fw.bin!squashfs@0x.../``, ``nand.bin!ubi@0x0/rootfs/``)."""
    from .filesystems import LABEL, extract_into
    with tempfile.TemporaryDirectory(prefix="gangmu-fs-") as tmp:
        extracted, notes = extract_into(root, Path(tmp))
        result.notes.extend(notes)
        if not extracted:
            return
        # The build configuration and build facts describe the tree, not what an image
        # in it holds.
        sub = _scan_tree(Path(tmp), rulebase, None, replace(options, kconfig=None), depth + 1)
    inside = [e + "/" for e in extracted]
    within: Dict[str, set] = {}
    for f in sub.findings:
        image = next((LABEL.split(e)[0] for e in inside if f.directory.startswith(e)),
                     None)
        if image is not None:
            within.setdefault(image, set()).add((f.upstream_name, f.version))
    # A banner the image's own scan read out of a file system's compressed blocks is
    # the same component the file system's scan names at its own file: keep that one.
    result.findings = [f for f in result.findings
                       if not (f.rule_id.startswith("binary/") and f.directory in within
                               and (f.upstream_name, f.version) in within[f.directory])]
    result.findings.extend(sub.findings)
    result.findings.sort(key=lambda f: (-f.confidence, f.directory))
    result.possible.extend(sub.possible)
    result.not_built.extend(sub.not_built)
    result.unknown.extend(sub.unknown)
    result.binaries.extend(sub.binaries)
    result.unidentified = sorted(result.unidentified + sub.unidentified)
    result.notes.extend(sub.notes)


def _store_params(rulebase: RuleBase) -> Tuple[int, int]:
    """The (k, window) most rules use; any rule using others falls back to its
    own directory prints, which is correct and merely slower."""
    counts: Dict[tuple, int] = {}
    for rule in rulebase:
        if rule.signature is not None:
            key = (rule.signature.signature.k, rule.signature.signature.window)
            counts[key] = counts.get(key, 0) + 1
    if not counts:
        return DEFAULT_K, DEFAULT_WINDOW
    return max(counts, key=lambda key: (counts[key], key))


def _scan(root: Path, rulebase: RuleBase, build_facts: Optional[BuildFacts],
          options: ScanOptions, store: AnalysisStore) -> ScanResult:
    engine = MatchEngine(rulebase=rulebase,
                         cache=PrintCache(jobs=options.jobs, store=store),
                         min_confidence=options.min_confidence)

    roots = discover_roots(root, rulebase, build_facts,
                           deep=options.deep, min_sources=options.min_sources)
    declarations = collect_declarations(root) if options.declared else []
    # A declared directory is always worth fingerprinting too: an RT-Thread
    # package declares only the wrapper's tag, and the rule base is what says
    # which upstream release is inside it.
    extra = {d.directory for d in declarations
             if d.directory is not None and not d.manifest_only and d.directory != root
             and root in d.directory.parents
             and not (build_facts and build_facts.compiled
                      and not build_facts.sources_under(d.directory))}
    roots = sorted(set(roots) | extra)
    specificity = {r.id: r.specificity for r in rulebase}

    engine.prefetch(roots)
    if options.stats is not None:
        options.stats["candidate_directories"] = len(roots)
    raw: List[Finding] = []
    unidentified: List[str] = []
    for directory in roots:
        found = engine.identify_directory(root, directory)
        engine.forget(directory)
        if found:
            raw.extend(found)
        else:
            unidentified.append(directory.relative_to(root).as_posix())

    if options.stats is not None:
        options.stats.update(engine.stats)
    # A claim made only because the copy lies somewhere below the directory goes to
    # the copy, where it competes with nothing else for the directory.
    raw = relocate(root, engine, store, raw, rulebase)
    raw = _drop_shadowing_ancestors(raw)
    findings = resolve(raw, specificity)
    findings = _drop_nested_duplicates(findings)
    if build_facts and build_facts.compiled:
        findings, unbuilt = _drop_root_claims_of_unbuilt_copies(root, findings, rulebase,
                                                                build_facts)
        if unbuilt:
            unbuilt_notes = [
                f"{name} matched a directory around it by its functions, but every copy "
                f"of it there ({where}) is outside the build, so it is not in this SBOM"
                for name, where in unbuilt]
        else:
            unbuilt_notes = []
    else:
        unbuilt_notes = []

    notes: List[str] = list(unbuilt_notes)
    if options.declared:
        findings, declared_notes = _apply_declarations(root, findings, rulebase,
                                              declarations, build_facts)
        notes.extend(declared_notes)

    absorbed: List[Tuple[str, List[str], str]] = []
    if options.loose:
        # What no directory explains: a component's files dropped in among the
        # project's own (app/lwprintf.c beside app/main.c).
        superseded: List[Finding] = []
        loose = find_loose(root, engine, store, findings,
                           build_facts.compiled if build_facts and build_facts.compiled else None,
                           asserted=options.possible_below, absorbed=absorbed,
                           superseded=superseded)
        # A directory that only encloses a copy found below it is not that copy.
        findings = [f for f in findings if not any(f is s for s in superseded)]
        # A resemblance at a directory gives way to the component's own files in it.
        placed = {(f.rule_id, f.directory) for f in loose}
        findings = [f for f in findings if f.identity_confidence >= options.possible_below
                    or not any(rid == f.rule_id and _within(d, f.directory) for rid, d in placed)]
        findings.extend(loose)
        # A rule that lost a directory to another is no alternative to it once it
        # has its own files there.
        for f in findings:
            f.alternatives = [a for a in f.alternatives if (a.rule_id, f.directory) not in placed]
        if options.stats is not None:
            options.stats["loose_findings"] = len(loose)

    # A directory inside an identified component is part of that component, not
    # a separate unknown. Reporting it would bury the unknowns that matter.
    identified = [f.directory.rstrip('/') + '/' for f in findings if not f.files]
    unidentified = [u for u in unidentified
                    if not any((u + '/').startswith(prefix) for prefix in identified)]

    if build_facts:
        for finding in findings:
            directory = root / finding.directory
            if finding.files:
                mine = {(root / f).resolve() for f in finding.files}
                finding.compiled_files = len(mine & build_facts.compiled)
                if build_facts.have_link_map:
                    finding.linked = bool(mine & build_facts.linked)
                continue
            compiled = build_facts.sources_under(directory)
            finding.compiled_files = len(compiled)
            if build_facts.have_link_map:
                finding.linked = bool(build_facts.linked_under(directory))

    if options.licenses:
        for finding in findings:
            _observe_licenses(root, finding)

    missing = empty_submodules(root)
    if missing:
        shown = ", ".join(missing[:8]) + (f" and {len(missing) - 8} more"
                                          if len(missing) > 8 else "")
        notes.append(f"{len(missing)} git submodule(s) declared in .gitmodules are "
                     f"empty, so anything they hold is not in this scan: {shown}. "
                     f"Run `git submodule update --init --recursive` and scan again.")

    findings.sort(key=lambda f: (-f.confidence, f.directory))
    binaries = []
    if options.binaries:
        facts_map = build_facts if build_facts is not None and build_facts.have_link_map \
            else None
        binaries = collect_binaries(
            root, facts_map.linked_archives if facts_map else None,
            _string_signatures(rulebase), _function_prints(rulebase),
            facts_map.link_map_stem if facts_map else "",
            _banner_patterns(rulebase))
        findings.extend(_binary_findings(binaries, rulebase))
        findings.extend(_module_kernel_findings(kernel_modules(root)))
        opaque = [b.path for b in binaries if b.opaque and b.linked is not False]
        if opaque:
            shown = ", ".join(opaque[:4]) + (f" and {len(opaque) - 4} more"
                                             if len(opaque) > 4 else "")
            notes.append(
                f"{len(opaque)} raw image(s) are high-entropy ({shown}): encrypted, compressed "
                "with a scheme the scan cannot unwrap, or not code at all. Nothing could be "
                "read from them, so any component inside is missing from this SBOM; unwrap or "
                "decrypt them first (the vendor's update tool, binwalk, unblob) and scan the result")
        unlinked = sum(1 for b in binaries if b.linked is False and b.container is None)
        if unlinked:
            notes.append(
                f"{unlinked} prebuilt binar(ies) in the tree are not named by the link map; "
                "they stay in the SBOM with scope 'excluded' (CycloneDX) so a monorepo's "
                "other boards do not read as shipped. --no-binaries leaves them out")
        findings.sort(key=lambda f: (-f.confidence, f.directory))
    not_built: List[Finding] = []
    if options.kconfig is not None and len(options.kconfig):
        findings, not_built = _apply_kconfig(findings, rulebase, options.kconfig)
        if not_built:
            notes.append(
                f"{len(not_built)} component(s) are in the tree but switched off in "
                f"{options.kconfig.path or 'the build configuration'}, so they are left "
                f"out: " + ", ".join(f"{f.upstream_name} ({f.directory})"
                                     for f in not_built[:6])
                + (f" and {len(not_built) - 6} more" if len(not_built) > 6 else "")
                + ". Use --no-kconfig to list them.")
    possible = [f for f in findings if f.identity_confidence < options.possible_below]
    if possible:
        findings = [f for f in findings if f.identity_confidence >= options.possible_below]
    _stamp_rule_packs(rulebase, findings, possible, not_built)
    stamp_support({r.id: r for r in rulebase}, options.support or [],
                            findings, possible, not_built)
    if options.support is not None and findings:
        gaps = sum(1 for f in findings if f.support is not None and f.support.status == "unknown")
        if gaps:
            notes.append(f"{gaps} of {len(findings)} component(s) have no support "
                         "status in the rules or the --support file; the SBOM says "
                         "'unknown' for them. FDA asks for the level of support and "
                         "the end-of-support date of every component")
    unknown = []
    if options.unknown:
        unknown = discover_unknown(
            root, [(f.directory, f.files, f.upstream_name) for f in findings + not_built
                   if not f.rule_id.startswith("binary/")] + absorbed,
            [(f.directory, f.files, f.rule_id) for f in possible], store)
        if unknown:
            notes.append(
                f"{len(unknown)} piece(s) of code look vendored but no rule names them "
                f"(own licence, copyright holder, manifest or function prefix): "
                + ", ".join(f"{u.name_hint or '?'} ({u.directory})" for u in unknown[:5])
                + (f" and {len(unknown) - 5} more" if len(unknown) > 5 else "")
                + ". They are not in the SBOM; see 'unknown' in the JSON output")
    return ScanResult(root=str(root), findings=findings, possible=possible,
                      not_built=not_built, unknown=unknown,
                      binaries=binaries,
                      unidentified=sorted(unidentified),
                      rules_loaded=len(rulebase),
                      build_facts_used=build_facts is not None,
                      notes=notes)


def _stamp_rule_packs(rulebase: RuleBase, *groups: List[Finding]) -> None:
    """Record, on each finding, which rule pack supplied the rule that matched.

    Without it an SBOM cannot say which part of the rule base a component's identity
    came from, so a team cannot tell what a vendor pack, or its subscription, is
    actually buying them. Findings from build declarations and binaries match no rule
    and are left unmarked.
    """
    if not rulebase.provenance:
        return
    for group in groups:
        for finding in group:
            for item in [finding] + list(finding.alternatives):
                known = rulebase.provenance.get(item.rule_id)
                if known:
                    item.rule_pack = known[0]
                    item.rule_pack_version = known[1] or None


def _within(path: str, directory: str) -> bool:
    return directory in ("", ".") or path == directory or path.startswith(directory.rstrip("/") + "/")


def _observe_licenses(root: Path, finding: Finding) -> None:
    directory = root / finding.directory
    if not directory.is_dir():
        return
    if finding.files:
        # The directory's licence files and other sources are the project's.
        finding.observed_licenses, _ = observe(directory, [root / f for f in finding.files])
        return
    headers, files = observe(directory)
    finding.observed_licenses = headers
    finding.license_files = files

def _apply_kconfig(findings: List[Finding], rulebase: RuleBase,
                   config: KconfigValues):
    by_id = {r.id: r for r in rulebase}
    kept: List[Finding] = []
    dropped: List[Finding] = []
    for finding in findings:
        rule = by_id.get(finding.rule_id)
        off = None
        if rule is not None:
            for gate in rule.config_gates:
                if gate.path is None or matches_suffix(finding.directory, [gate.path]):
                    off = disabled_by(gate.symbols, config)
                    break
        if off:
            finding.config_off = off
            dropped.append(finding)
        else:
            kept.append(finding)
    return kept, dropped


BINARY_IDENTITY = 0.70      # a banner proves the library is inside, not that it is unmodified
BINARY_VERSION = 0.60
BINARY_SYMBOLS_IDENTITY = 0.65   # an exported API names the library, but every release exports it
BINARY_METADATA = 0.90      # the toolchain recorded the dependency list on purpose (Go, Rust)
BINARY_IMPORT_IDENTITY = 0.50    # an import is a run-time dependency, not code inside the file
BINARY_SIDECAR = 0.85       # a .deps.json is exact but a separate file, so it can be stale
BINARY_FILE_NAME = 0.55     # the release in a library's file name (version only): the packager's choice, not the code's
BINARY_ASSEMBLY = 0.50      # a .NET assembly named like a NuGet package; nobody confirmed it
METADATA_METHODS = ("go-buildinfo", "cargo-auditable", "package-note", "esp-image")
WEAK_DEPENDENCY_METHODS = ("imports", "dotnet-reference")   # needed at run time, release unknown


def _string_signatures(rulebase: RuleBase):
    return [(r.upstream_name, _norm(r.ships_as or r.upstream_name), r.binary_strings.load())
            for r in rulebase if r.binary_strings is not None]


def _banner_patterns(rulebase: RuleBase):
    """The version banners rules supply for their component (``identity.binary_banners``)."""
    return [(_norm(r.ships_as or r.upstream_name), r.upstream_name, re.compile(pattern.encode()))
            for r in rulebase for pattern in r.binary_banners]


def _function_prints(rulebase: RuleBase):
    # a rule may carry one sidecar per architecture; the matcher tries the one built for the
    # image's CPU first (binaries._by_functions). Functions two rules' prints share are
    # evidence for neither (fprint.segment_prints).
    from .fprint import segment_prints
    items = [(r.upstream_name, _norm(r.ships_as or r.upstream_name), spec.load())
             for r in rulebase for spec in r.binary_function_specs()]
    if len(items) < 2:
        return items
    prints = segment_prints([(name, p) for _, name, p in items])
    return [(display, name, p) for (display, name, _), p in zip(items, prints)]


def _binary_summary(emb, version: Optional[str]) -> str:
    if emb.method == "package-note":
        return (f"{emb.banner}: the packaging metadata its distribution's build wrote into "
                "this file (the ELF .note.package), so it is the package the file was built "
                "for; the version includes the distribution's revision and may carry fixes "
                "backported from later upstream releases, so it is not compared with upstream "
                "advisories as an upstream release")
    if emb.method == "esp-image":
        return (f"{emb.banner}; this is what the SDK states about itself in the firmware, "
                "not a comparison with its code"
                + ("" if version else "; it names a build between releases, so no release "
                   "is asserted"))
    if emb.method in METADATA_METHODS:
        return (f"{emb.banner}: the toolchain recorded this dependency list in the binary, so it "
                "is the version the build resolved" + (
                    "; a replace directive means the code compiled in is not that release"
                    if emb.modified else
                    "; a patch applied after resolution would not show here"))
    if emb.method == "file-name":
        return (f"{emb.banner}: the release is in the library's file name, which agrees with its "
                "own SONAME; the packager chose that name, the code was not compared with "
                "upstream, and the release it names may carry the distribution's backported "
                "fixes")
    if emb.method == "deps-json":
        return (f"{emb.banner}: listed in the program's .deps.json, which the .NET SDK writes at "
                "build time with the package versions it restored; it is a separate file, so it "
                "can differ from the DLLs actually shipped")
    if emb.method == "dotnet-reference":
        return (f"{emb.banner}: this assembly refers to it, so it is needed at run time, but "
                "the package and release cannot be named from a reference, because an assembly "
                "version often stays the same across package releases")
    if emb.method == "dotnet-assembly":
        return (f"{emb.banner}; the name and version are the author's own text and nothing here "
                "shows the file was published as that NuGet package, so a reviewer should "
                "confirm before treating it as one")
    if emb.method == "version-info":
        return (f"the Windows version resource of this binary states {emb.banner}; its author "
                "wrote that text, so it names the library but can be stale or copied by a "
                "wrapper, and it is not proof of an unmodified copy")
    if emb.method == "imports":
        return (f"{emb.banner}: this binary needs the library at run time, but the library "
                "is a separate file and not part of this one, and a DLL name never says "
                "which release is installed")
    if emb.method == "functions":
        return (f"{emb.banner} were matched by the strings and constants they use; the "
                "library is inside this binary, but a modified function can keep both, so "
                "this is not proof of unmodified upstream code")
    if emb.method == "anchored":
        return (f"{emb.banner}: the program's own version format string names it, and that "
                "release string is the only one of its version's shape in the file; the "
                "code was not compared with upstream, and a distribution may carry fixes "
                "backported from later releases")
    if emb.method == "strings":
        return (f"{emb.banner} appear in this prebuilt binary; the library is inside it, "
                "but string constants survive a modified copy, so this is not proof of "
                "unmodified upstream code")
    if version:
        return (f"the string {emb.banner!r} is compiled into this prebuilt binary; the "
                "library is inside it, but its code cannot be compared with upstream")
    return (f"{emb.banner} are exported by this prebuilt binary; the library is inside "
            "it, but no release can be named from an API that every release exports")


def _binary_findings(binaries, rulebase: RuleBase) -> List[Finding]:
    """One finding per (library, version) banner found inside a prebuilt binary."""
    from .declared_linux import KNOWN
    out: List[Finding] = []
    for blob in binaries:
        for emb in blob.embedded:
            if emb.vendor_component:
                continue                      # a vendor's own component: no upstream to name
            exact = emb.method in METADATA_METHODS
            rule = None if emb.purl else _rule_by_name(rulebase, emb.display_name)
            known = KNOWN.get(emb.name)
            version = emb.version or None         # "": found by API symbols, no release
            purl = emb.purl or (rule.purl_with_version(version) if rule
                                else f"pkg:generic/{emb.name}"
                                + (f"@{version}" if version and "~" not in version else ""))
            cpe_aliases = rule.cpe_aliases_with_version(version) if rule else []
            cpe = emb.cpe or (rule.cpe_with_version(version) if rule
                              else _spliced(known[1], version) if known else None)
            if exact and version:
                identity = version_conf = BINARY_METADATA
            elif emb.method in WEAK_DEPENDENCY_METHODS:
                identity, version_conf = BINARY_IMPORT_IDENTITY, 0.0
            elif emb.method == "deps-json":
                identity = version_conf = BINARY_SIDECAR
            elif emb.method == "dotnet-assembly":
                identity = version_conf = BINARY_ASSEMBLY
            elif emb.method == "file-name" and version:
                identity, version_conf = BINARY_IDENTITY, BINARY_FILE_NAME
            elif version:
                identity, version_conf = BINARY_IDENTITY, BINARY_VERSION
            else:
                identity, version_conf = BINARY_SYMBOLS_IDENTITY, 0.0
            out.append(Finding(
                directory=blob.path,
                rule_id=f"binary/{emb.name}",
                upstream_name=rule.upstream_name if rule else emb.display_name,
                purl=purl, cpe=cpe, cpe_aliases=cpe_aliases,
                homepage=rule.homepage if rule else None,
                declared_license=rule.license if rule else None,
                version=version,
                version_source=("binary-metadata" if exact else
                                "binary-sidecar" if emb.method == "deps-json" else
                                "binary-version-info" if emb.method == "version-info" else
                                "binary-file-name" if emb.method == "file-name" else
                                "binary-string" if version else "unknown"),
                identity_confidence=identity,
                version_confidence=version_conf,
                vendor_patched=emb.modified,
                patch_hint="go.mod replace directive" if emb.modified else None,
                supplier=rule.supplier if rule else None,
                evidence=[Evidence(
                    technique=Technique.OTHER,
                    confidence=identity,
                    summary=_binary_summary(emb, version),
                    locator=blob.path)],
                content_hash=blob.sha256,
                linked=blob.linked,
            ))
    return out


def _module_kernel_findings(kernels) -> List[Finding]:
    """The Linux kernel a root file system's modules were built for (their vermagic)."""
    from .declared_linux import KNOWN
    out: List[Finding] = []
    cpe_any = KNOWN["linux-kernel"][1]
    for k in kernels:
        summary = (f"the vermagic of {k.modules} kernel module(s) here names kernel "
                   f"{k.release}; the kernel refuses a module built for another release, so "
                   "this is the kernel that runs them, though a vendor kernel carries its own "
                   "patches and its version alone does not say which fixes it has")
        out.append(Finding(
            directory=k.directory,
            rule_id="binary/linux-kernel",
            upstream_name="Linux kernel",
            purl=f"pkg:generic/linux@{k.version}",
            cpe=_spliced(cpe_any, k.version),
            version=k.version,
            version_source="binary-string",
            identity_confidence=BINARY_IDENTITY,
            version_confidence=BINARY_VERSION,
            evidence=[Evidence(technique=Technique.OTHER, confidence=BINARY_IDENTITY,
                               summary=summary, locator=k.directory)],
        ))
    return out


def _apply_declarations(root: Path, findings: List[Finding], rulebase: RuleBase,
                        declarations: List[Declaration],
                        build_facts: Optional[BuildFacts]):
    """Fold package-manager declarations into the fingerprint findings.

    A declaration on a directory a rule already identified becomes evidence on
    that finding (and supplies the version when it is an upstream version and
    nothing stronger did). A declaration nobody's rule covers becomes a finding
    of its own -- that is the case package managers exist for.
    """
    notes: List[str] = []
    ignored = 0
    by_dir = {f.directory: f for f in findings}
    out = list(findings)
    for decl in declarations:
        if decl.directory is None:
            notes.append(f"{decl.ecosystem}: package {decl.name}"
                         + (f" {decl.version}" if decl.version else "")
                         + f" is selected in {decl.source} but not downloaded; "
                           "it is not in this SBOM until it is on disk")
            continue
        try:
            rel = decl.directory.relative_to(root).as_posix() or "."
        except ValueError:
            continue
        if (not decl.manifest_only and build_facts and build_facts.compiled
                and not build_facts.sources_under(decl.directory)):
            # Same test discovery applies to every other candidate.
            continue
        if (decl.manifest_only and (decl.ecosystem in ("renesas-fsp", "renesas-smc",
                                                       "vendor-tool", "autosar",
                                                       "rtos-platform")
                                    or decl.source.endswith((".uvprojx", ".uvproj")))
                and build_facts and build_facts.compiled
                and not build_facts.sources_under((root / decl.source).parent)):
            # Another project's configuration in the same tree: the build in hand
            # compiles nothing of that project, so it ships none of its selection.
            continue
        if _is_sample_of_component(rel, findings):
            ignored += 1
            continue
        evidence = Evidence(
            technique=Technique.MANIFEST_ANALYSIS,
            confidence=DECLARED_CONFIDENCE,
            summary=_declaration_summary(decl),
            locator=decl.source,
        )
        existing = None if decl.manifest_only else by_dir.get(rel)
        if existing is None and not decl.manifest_only:
            existing = _identified_inside(rel, decl, findings)
        if existing is not None and _same_component(existing, decl):
            existing.evidence.append(evidence)
            if (decl.ecosystem in _VENDOR_MANIFESTS and decl.supplier
                    and existing.vendor_patched and not existing.vendor_name):
                existing.vendor_name = decl.supplier    # whose fork this copy is
            if (decl.ecosystem in _VENDOR_MANIFESTS and not decl.manifest_only
                    and existing.identity_confidence < MANIFEST_CORROBORATED):
                # The code resembles the component only in part (Espressif's
                # wpa_supplicant shares two thirds of its functions with hostap 2.10)
                # and the vendor's own manifest for that directory names it: the
                # two together are the component, not a resemblance.
                existing.identity_confidence = MANIFEST_CORROBORATED
                existing.evidence.append(Evidence(
                    technique=Technique.OTHER, confidence=MANIFEST_CORROBORATED,
                    summary=(f"a partial resemblance to {existing.upstream_name} is "
                             f"corroborated by {decl.source}, the vendor's own "
                             "manifest for this directory"),
                    locator=decl.source))
            _take_dependencies(existing, decl)
            if decl.version_is_upstream and decl.version == existing.version:
                # Two independent sources agree on the release.
                existing.version_confidence = max(existing.version_confidence,
                                                  DECLARED_CONFIDENCE)
            if (decl.version_is_upstream and decl.version
                    and existing.version != decl.version):
                narrows = (existing.version is not None and "~" in existing.version
                           and _in_range(decl.version, existing.version))
                if narrows:
                    # The functions give a span and the project's own manifest names
                    # one release inside it (Tasmota's MFRC522: 1.4.3~1.4.9 and
                    # library.json 1.4.7): the two agree, and the manifest is exact.
                    existing.evidence.append(Evidence(
                        technique=Technique.OTHER, confidence=0.0,
                        summary=(f"{decl.source} declares {decl.version}, inside the "
                                 f"span {existing.version} the code reads as: the "
                                 "release is taken from the declaration"),
                        locator=decl.source))
                if narrows or existing.version is None or existing.version_source in (
                        None, "signature-reference"):
                    rule = _rule_by_id(rulebase, existing.rule_id)
                    existing.version = decl.version
                    existing.version_source = "declared"
                    existing.version_confidence = DECLARED_CONFIDENCE
                    if rule is not None:
                        existing.purl = rule.purl_with_version(decl.version)
                        existing.cpe = rule.cpe_with_version(decl.version)
                        existing.cpe_aliases = rule.cpe_aliases_with_version(decl.version)
                else:
                    existing.evidence.append(Evidence(
                        technique=Technique.OTHER, confidence=0.0,
                        summary=(f"{decl.source} declares {decl.version} but the "
                                 f"code reads as {existing.version} "
                                 f"({existing.version_source}); a reviewer should "
                                 "decide which is true"),
                        locator=decl.source))
            continue
        finding = _declared_finding(rel, decl, rulebase, evidence)
        _take_dependencies(finding, decl)
        out.append(finding)
        if existing is None and not decl.manifest_only:
            by_dir[rel] = finding
    if ignored:
        notes.append(f"{ignored} declaration(s) under example, test or doc "
                     "directories of an identified component were not reported "
                     "as components of their own: they describe how that "
                     "component is demonstrated, not what this firmware ships")
    return out, notes


# Directories that hold a component's demonstrations rather than its product.
_NON_SHIPPING = frozenset({"example", "examples", "sample", "samples", "demo",
                           "demos", "test", "tests", "doc", "docs"})


def _is_sample_of_component(rel: str, findings: List[Finding]) -> bool:
    """Is *rel* an example or test directory inside an identified component?

    nanopb's tree carries a ``conanfile.py`` and a ``platformio.ini`` under
    ``examples/``; reading them as dependencies of the firmware reported nanopb
    a second time, at a different version, under a path that is not shipped.
    Only a directory inside a component the scan already identified qualifies,
    so a project's own ``examples`` folder is still read.
    """
    for f in findings:
        if f.directory in (".", "") or rel == f.directory \
                or not rel.startswith(f.directory.rstrip("/") + "/"):
            continue
        inside = rel[len(f.directory.rstrip("/")) + 1:].split("/")
        if any(part.lower() in _NON_SHIPPING for part in inside):
            return True
    return False


def _identified_inside(rel: str, decl: Declaration,
                       findings: List[Finding]) -> Optional[Finding]:
    """The one finding of this component below the declared directory.

    A configurator declares where it copies a component (``ra/arm/CMSIS_6``) and the
    rule identifies the component at the directory its markers are in
    (``ra/arm/CMSIS_6/CMSIS/Core/Include``). They are one component, not two. Only
    an unambiguous single match counts.
    """
    if rel in (".", ""):
        return None
    prefix = rel.rstrip("/") + "/"
    inside = [f for f in findings
              if f.directory.startswith(prefix) and _same_component(f, decl)]
    return inside[0] if len(inside) == 1 else None


def _take_dependencies(finding: Finding, decl: Declaration) -> None:
    if decl.component and not finding.component_name:
        finding.component_name = decl.component
    for dep in decl.depends_on:
        if dep not in finding.depends_on:
            finding.depends_on.append(dep)


def _declared_finding(rel: str, decl: Declaration, rulebase: RuleBase,
                      evidence: Evidence) -> Finding:
    rule = _rule_by_name(rulebase, decl.name) if decl.version_is_upstream else None
    version = decl.version
    purl = decl.purl
    cpe = _spliced(decl.cpe, version)
    cpe_aliases: List[str] = []
    if rule is not None:
        # The upstream version is declared, so the rule's upstream identifiers
        # apply as they are. (An RT-Thread package version never reaches here:
        # splicing a wrapper's tag into the upstream CPE would match the wrong
        # CVEs, or none.)
        purl = rule.purl_with_version(version) or purl
        cpe = rule.cpe_with_version(version)
        cpe_aliases = rule.cpe_aliases_with_version(version)
    return Finding(
        directory=rel,
        rule_id=f"declared/{decl.ecosystem}/{decl.name}",
        upstream_name=rule.upstream_name if rule else (decl.display_name or decl.name),
        purl=purl,
        cpe=cpe,
        cpe_aliases=cpe_aliases,
        homepage=decl.upstream_url or (rule.homepage if rule else None),
        declared_license=(rule.license if rule and rule.license else
                          _spdx_or_none(decl.license)),
        version=version,
        version_source="declared" if version else None,
        identity_confidence=DECLARED_CONFIDENCE,
        version_confidence=DECLARED_CONFIDENCE if version else 0.0,
        supplier=rule.supplier if rule else decl.supplier,
        evidence=[evidence],
        path_match=2,
        vendor_patched=decl.forked,
        patch_hint=decl.fork_note,
    )


def _spliced(cpe: Optional[str], version: Optional[str]) -> Optional[str]:
    if not cpe:
        return None
    parts = split_cpe(cpe)
    if version and "~" not in version and len(parts) > 5:
        parts[5] = escape_value(version)
    return join_cpe(parts)


# Manifests a chip vendor writes about the third-party code in its own SDK.
_VENDOR_MANIFESTS = frozenset({"esp-idf-sbom"})
MANIFEST_CORROBORATED = 0.80


def _declaration_summary(decl: Declaration) -> str:
    what = decl.name + (f" {decl.version}" if decl.version else "")
    if decl.ecosystem in _VENDOR_MANIFESTS and decl.description:
        return decl.description
    if decl.ecosystem in ("renesas-fsp", "renesas-smc", "mcu-library", "vendor-tool",
                          "autosar", "rtos-platform") and decl.description:
        return decl.description
    if decl.ecosystem == "vendor-sdk":
        return (f"{decl.source} states {what}, released by {decl.supplier}; the "
                "vendor's own HAL and drivers in this tree belong to this release")
    if decl.ecosystem in ("buildroot", "openwrt"):
        return (f"{decl.ecosystem} package {what} is selected in {decl.source}; "
                "the recipe pins this upstream version")
    if decl.ecosystem in ("dpkg", "opkg", "apk"):
        return (decl.description if decl.description and not decl.version_is_upstream
                else f"{decl.ecosystem} package {what} is installed per {decl.source}")
    if decl.ecosystem == "yocto":
        return (f"Yocto: {decl.source} lists {what}"
                + (f" ({decl.description})" if decl.description else ""))
    if decl.ecosystem in ("conan", "bazel", "cmake", "vcpkg", "meson", "cargo"):
        return (decl.description if decl.description and not decl.version
                else f"{decl.ecosystem} dependency {what} declared in {decl.source}")
    if decl.ecosystem == "cmsis-pack" and decl.description and \
            decl.description.startswith("Keil RTE"):
        return decl.description
    if decl.ecosystem in ("stm32cube", "cmsis-pack"):
        return (decl.description if decl.description and not decl.version
                else f"{decl.supplier} package {what} states its own release in {decl.source}")
    if decl.ecosystem == "platformio":
        return (decl.description if decl.manifest_only and decl.description
                else f"PlatformIO library {what} installed per {decl.source}")
    if decl.ecosystem == "kbuild":
        return f"{decl.source} states {what}" + (
            f" ({decl.fork_note})" if decl.fork_note else "")
    if decl.ecosystem == "rt-thread":
        return (f"RT-Thread package {what} selected in {decl.source}; the version "
                "is the package's tag, not necessarily the upstream release")
    if decl.supplier and not decl.upstream_url:
        return (f"OpenHarmony {decl.source} declares component {what}"
                + (f", depending on {', '.join(decl.depends_on)}"
                   if decl.depends_on else ""))
    return f"OpenHarmony {decl.source} declares {what}" + (
        f" from {decl.upstream_url}" if decl.upstream_url else "")


def _same_component(finding: Finding, decl: Declaration) -> bool:
    if decl.ecosystem == "rt-thread":
        return True        # package names are RT-Thread's; the rule's identity wins
    if _norm(finding.upstream_name) == _norm(decl.name) or \
            _norm(finding.renamed_from or "") == _norm(decl.name):
        return True
    if decl.cpe and finding.cpe and _cpe_product(decl.cpe) == _cpe_product(finding.cpe):
        return True
    if decl.ecosystem == "esp-idf-sbom":
        # Espressif's names ("freertos", "Apache Mynewt Nimble", "openthread
        # component") are the upstream's, give or take a word: one holds the other.
        a, b = _norm(finding.upstream_name), _norm(decl.name)
        short, long_ = sorted((a, b), key=len)
        return len(short) >= 4 and short in long_
    return False


def _cpe_product(cpe: str) -> tuple:
    parts = cpe.split(":")
    return tuple(parts[3:5]) if len(parts) > 4 else ()


def _rule_by_id(rulebase: RuleBase, rule_id: str) -> Optional[Rule]:
    return next((r for r in rulebase if r.id == rule_id), None)


def _rule_by_name(rulebase: RuleBase, name: str) -> Optional[Rule]:
    """An upstream rule for this name, preferring one that is not a vendor fork."""
    matches = [r for r in rulebase
               if _norm(r.upstream_name) == _norm(name)
               or _norm(r.ships_as or "") == _norm(name)]
    matches.sort(key=lambda r: (r.patched, r.id))
    return matches[0] if matches else None


def _norm(name: str) -> str:
    return "".join(c for c in name.lower() if c.isalnum())


_SPDX_ALIASES = {
    "mit license": "MIT", "mit": "MIT",
    "apache license 2.0": "Apache-2.0", "apache license v2.0": "Apache-2.0",
    "apache-2.0": "Apache-2.0", "apache 2.0": "Apache-2.0",
    "bsd 3-clause license": "BSD-3-Clause", "bsd-3-clause": "BSD-3-Clause",
    "bsd 2-clause license": "BSD-2-Clause", "bsd-2-clause": "BSD-2-Clause",
    "zlib license": "Zlib", "zlib": "Zlib",
    "isc license": "ISC", "isc": "ISC",
    "openssl license": "OpenSSL",
}


def _spdx_or_none(license_text: Optional[str]) -> Optional[str]:
    """Only an unambiguous SPDX id goes into the SBOM's licence field.

    OpenHarmony writes licences as prose ("MIT License", "GPL V2.0 and LGPL
    V2.1"). Guessing an id from a compound phrase is how licence fields go
    wrong, so anything not in a short, exact table is left out.
    """
    if not license_text:
        return None
    return _SPDX_ALIASES.get(license_text.strip().lower())


def _explains(inner: Finding, outer: Finding) -> bool:
    """Does the nested claim say everything the enclosing one does?

    Identity must be at least as strong. The version must be the same one (or
    the enclosing claim has none): which evidence produced it is not a reason to
    keep the parent, or a probe at 0.85 loses to a function match at 0.88 for
    the very same release. Where the versions differ, the more confident claim
    wins, so an exact release at the root is not traded for an inner range.
    """
    if inner.identity_confidence < outer.identity_confidence:
        return False
    # A file the rule pins by hash, found where the rule puts it relative to the
    # enclosing directory, says that directory is the component's root: an
    # ancestor that only contains the code (os/ around dfs/elmfat) has none at its
    # own level. pf-ring's root keeps its anchor against drivers/intel, which
    # matches the same release by functions alone.
    if _hash_matched(outer) and not _hash_matched(inner):
        return False
    if outer.version is None or inner.version == outer.version:
        return True
    # A range voted from the functions an ancestor contains does not outweigh the
    # release the component's own files state: lwIP's init.h says 2.2.0 while the
    # repository root around it reads as 2.1.0~2.1.3 by its functions.
    if ("~" in outer.version and inner.version and "~" not in inner.version
            and outer.version_source == "functions"):
        return True
    return inner.confidence >= outer.confidence


def _hash_matched(finding: Finding) -> bool:
    return any(e.technique is Technique.HASH_COMPARISON
               for e in getattr(finding, "evidence", ()))


def _drop_root_claims_of_unbuilt_copies(root: Path, findings: List[Finding],
                                        rulebase: RuleBase, build_facts: BuildFacts):
    """Drop a claim that only an unbuilt copy of the component, below it, makes.

    Function containment at a directory counts every file under it. With build facts,
    the directory a component's markers name is dropped when nothing in it is compiled,
    so a copy the build leaves out left only the claim of a directory around it (the
    scan root, or a whole vendor SDK whose other files are built), and the SBOM
    reported it as shipped: lwIP in a repository whose demo builds FreeRTOS+TCP, FatFs
    in the nRF5 SDK of a project that never mounts a file system. Where the claimed
    directory is not itself a copy and every copy the rule's markers locate inside it
    is outside the build, the claim is that copy's.
    """
    from .match.engine import flat_prefix
    rules = {r.id: r for r in rulebase}
    kept: List[Finding] = []
    dropped: List[Tuple[str, str]] = []
    for finding in findings:
        rule = rules.get(finding.rule_id)
        if (rule is None or _hash_matched(finding) or finding.files
                or not _found_by_containment(finding)):
            kept.append(finding)
            continue
        where = root / finding.directory if finding.directory not in (".", "") else root
        copies = _marker_copies(where, rule, flat_prefix(rule))
        if where in copies or not copies or any(build_facts.sources_under(c)
                                                for c in copies):
            kept.append(finding)
            continue
        shown = ", ".join(c.relative_to(root).as_posix() for c in copies[:3])
        dropped.append((finding.upstream_name, shown))
    return kept, dropped


def _found_by_containment(finding: Finding) -> bool:
    """Identified because a directory contains the component's functions."""
    return finding.version_source == "functions" or any(
        e.technique is Technique.AST_FINGERPRINT and "functions of" in e.summary
        for e in finding.evidence)


def _marker_copies(root: Path, rule: Rule, prefix: Optional[str]) -> List[Path]:
    """Directories holding all of *rule*'s marker files (or, for a flattened copy,
    the markers without the rule's ``src/``)."""
    markers = [m.strip("/") for m in rule.marker_files if m.strip("/")]
    if not markers:
        return []
    sets = [markers]
    if prefix and all(m.startswith(prefix + "/") for m in markers):
        sets.append([m[len(prefix) + 1:] for m in markers])
    found: List[Path] = []
    for marker_set in sets:
        head = marker_set[0]
        for hit in root.rglob(head.rpartition("/")[2]):
            if not hit.as_posix().endswith("/" + head):
                continue
            base = Path(hit.as_posix()[:-len(head) - 1])
            if all((base / m).is_file() for m in marker_set) \
                    and not any(base == f or f in base.parents for f in found):
                found.append(base)
    return found


def _drop_shadowing_ancestors(candidates: List[Finding]) -> List[Finding]:
    """Remove a claim made at a parent directory that a child already explains.

    Function containment looks at everything under a directory, so a component
    that lives in ``os/components/dfs/elmfat`` also fires, as strongly, at ``os``
    and at every directory between. ``resolve`` keeps one winner per directory,
    so that second claim used to take ``os`` away from the RT-Thread kernel that
    owns it, and the later duplicate pass then removed the correct, deeper
    location. The claim is dropped per candidate, before resolving, and only
    when the descendant is at least as confident, version included: a weaker
    nested match (Mbed TLS's ``tf-psa-crypto``) never displaces the real root,
    and a root that pins an exact release is not traded for an inner range.
    """
    by_name: dict = {}
    for finding in candidates:
        by_name.setdefault(finding.upstream_name, []).append(finding)
    shadowed = set()
    for group in by_name.values():
        if len(group) < 2:
            continue
        for outer in group:
            prefix = outer.directory.rstrip("/") + "/"
            for inner in group:
                if (inner is not outer and inner.directory != outer.directory
                        and (outer.directory in (".", "")
                             or inner.directory.startswith(prefix))
                        and _explains(inner, outer)):
                    shadowed.add(id(outer))
                    break
    return [f for f in candidates if id(f) not in shadowed]


def _in_range(release: str, span: str) -> bool:
    """Is *release* one of the releases the ``low~high`` *span* takes in? Not when
    either end cannot be set against it."""
    low, _, high = span.partition("~")
    above = compare(release, low)
    below = compare(release, high or low)
    return above is not None and below is not None and above >= 0 and below <= 0


def _distinct_releases(a: Optional[str], b: Optional[str]) -> bool:
    """Do two reported versions (a release or a ``low~high`` range) share no
    release? Unknown or unorderable versions are not known to differ."""
    if not a or not b:
        return False
    lo_a, _, hi_a = a.partition("~")
    lo_b, _, hi_b = b.partition("~")
    hi_a, hi_b = hi_a or lo_a, hi_b or lo_b
    below = compare(hi_a, lo_b)
    above = compare(hi_b, lo_a)
    if below is None or above is None:
        return False
    return below < 0 or above < 0


def _drop_nested_duplicates(findings: List[Finding]) -> List[Finding]:
    """A wrapper directory and the component inside it are one component.

    ESP-IDF's ``components/lwip`` wraps ``components/lwip/lwip``; Mbed TLS
    contains ``tf-psa-crypto``, which matches the Mbed TLS rule too. Reporting
    both would double-count.

    Which one survives is decided by confidence, not by depth. An earlier
    version always preferred the deeper directory and so reported Mbed TLS as
    its own sub-library at 0.75 while silently dropping the 0.95 match on the
    real component root.
    """
    def is_ancestor(a: str, b: str) -> bool:
        if a.strip("/") in (".", ""):           # the scan root holds everything else
            return b.strip("/") not in (".", "")
        return b != a and b.startswith(a.rstrip("/") + "/")

    dropped = set()
    # A directory holding two or more copies of the component side by side
    # (the Allwinner R128 SDK keeps FreeRTOS/ 10.2.0 and FreeRTOS-orig/ 10.4.3
    # under kernel/) wraps those copies and is none of them: it matched only
    # because it contains them all. Each copy is reported, not the wrapper.
    # Only when the copies are of different releases and the wrapper has no
    # byte-for-byte evidence of its own: a component root found by its anchor
    # (pf-ring, whose drivers/ and kernel/ match the same rule and release)
    # is the component, not a wrapper.
    for outer in findings:
        if any(e.technique is Technique.HASH_COMPARISON and e.confidence > 0
               for e in outer.evidence):
            continue
        inside = [f for f in findings
                  if f.upstream_name == outer.upstream_name
                  and is_ancestor(outer.directory, f.directory)]
        apart = [f for f in inside
                 if not any(is_ancestor(o.directory, f.directory) for o in inside)]
        if any(_distinct_releases(a.version, b.version)
               for k, a in enumerate(apart) for b in apart[k + 1:]):
            dropped.add(outer.directory)
    for i, outer in enumerate(findings):
        if outer.directory in dropped:
            continue
        for j, inner in enumerate(findings):
            if i == j or outer.upstream_name != inner.upstream_name:
                continue
            if inner.directory in dropped:
                continue
            if not is_ancestor(outer.directory, inner.directory):
                continue
            # Same component, one inside the other. A rule for one vendor's copy
            # found away from where that copy lives gives way to one that is not:
            # Zephyr's FatFs rule on ESP-IDF's components/fatfs, with the generic
            # FatFs rule's finding in its src/. Otherwise keep the stronger claim;
            # on a tie keep the deeper one, which is the more specific path.
            if outer.away != inner.away:
                dropped.add(outer.directory if outer.away else inner.directory)
            elif inner.confidence > outer.confidence:
                dropped.add(outer.directory)
            elif outer.confidence > inner.confidence:
                dropped.add(inner.directory)
            else:
                dropped.add(outer.directory)
    return [f for f in findings if f.directory not in dropped]
