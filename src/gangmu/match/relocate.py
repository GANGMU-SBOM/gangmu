"""Claims made at a directory that only contains the component, moved to where it is.

Function containment looks at everything under a directory, so a component whose own
directory is not a candidate (LuatOS's ``components/sqlite3`` has no licence file, no
manifest and no name a rule expects) is found only at an ancestor: the scan root, a
``components/`` folder. There it competes with every other claim on that directory,
and ``resolve`` keeps one winner per directory, so all but one such component were
lost.

The files tell where the component is. For a claim found by its functions at a
directory that is mostly other code (the component's application functions are at
most ``OWN_SHARE`` of what its files hold), the analysed files are asked which of
those functions each holds; when the files of one subdirectory hold at least
``HOME_SHARE`` of them, the rule is put to that subdirectory with the engine's own
tiers, and its finding there replaces the claim on the ancestor. A component spread
over the ancestor (no subdirectory holds enough) stays where it was found.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path, PurePosixPath
from typing import List, Optional, Tuple

from ..analysis import AnalysisStore
from ..dirprint import DEFAULT_EXCLUDE, DEFAULT_INCLUDE
from ..manifest import read_manifest
from ..model import Evidence, Finding, Technique
from ..rules.loader import RuleBase
from ..rules.schema import Rule
from .engine import MatchEngine

HOME_SHARE = 0.90           # of the matched functions that must lie in the subdirectory
HOME_MIN_FUNCTIONS = 8      # matched functions below which a location proves nothing
OWN_SHARE = 0.50            # of the directory's functions: above it, the directory is the copy


def relocate(root: Path, engine: MatchEngine, store: Optional[AnalysisStore],
             raw: List[Finding], rulebase: RuleBase) -> List[Finding]:
    """*raw* with each claim on a directory that only encloses the copy moved to the
    copy's own directory, or dropped where the copy was found there already."""
    if store is None:
        return raw
    root = Path(root)
    rules = {r.id: r for r in rulebase}
    claimed = {(f.rule_id, f.directory) for f in raw}
    out: List[Finding] = []
    for finding in raw:
        rule = rules.get(finding.rule_id)
        if rule is None or not _movable(finding, rule):
            out.append(finding)
            continue
        spread = _spread(root, store, finding, rule)
        if spread is None:
            out.append(finding)        # the directory is the copy, or too little to tell
            continue
        total, per_dir = spread
        below = _claims_below(rule.id, finding.directory, claimed)
        if below and sum(per_dir.get(d, 0) for d in below) >= HOME_SHARE * total:
            # Found by its own directory below, which holds the copy: this claim only
            # encloses it. Kept, it could outrank that finding (a partial copy scores
            # lower than a loose resemblance over the whole tree) and take its place.
            # Claims below that hold only part of what matched here (PX4's driver
            # directories, under a PX4 checkout) are fragments of this copy instead.
            continue
        if below:
            out.append(finding)
            continue
        homes = [d for d, n in per_dir.items() if n >= HOME_SHARE * total]
        moved = (_identify_at(root, engine, rule, max(homes, key=lambda d: d.count("/")),
                              finding) if homes else None)
        if moved is not None:
            claimed.add((moved.rule_id, moved.directory))
            out.append(moved)
        else:
            out.append(finding)
    return out


def _claims_below(rule_id: str, start: str, claimed) -> List[str]:
    """The outermost directories under *start* the same rule was found at."""
    start = start.strip("/")
    found = sorted({d.strip("/") for rid, d in claimed
                    if rid == rule_id and d.strip("/") != start
                    and (start in ("", ".") or d.strip("/").startswith(start + "/"))})
    outer: List[str] = []
    for d in found:
        if not any(d.startswith(o + "/") for o in outer):
            outer.append(d)
    return outer


def _movable(finding: Finding, rule: Rule) -> bool:
    if rule.functions is None or finding.files:
        return False
    if any(e.technique is Technique.HASH_COMPARISON and e.confidence > 0
           for e in finding.evidence):
        return False                   # an anchor file says where the copy is
    return finding.version_source == "functions" or any(
        e.technique is Technique.AST_FINGERPRINT and "functions of" in e.summary
        for e in finding.evidence)


def _spread(root: Path, store: AnalysisStore, finding: Finding,
            rule: Rule) -> Optional[Tuple[int, Counter]]:
    """(matched, matched per strict subdirectory) for a directory that is mostly other
    code; None where the component's application functions are more than
    ``OWN_SHARE`` of what the directory's files hold (it is the copy) or too few."""
    base = finding.directory.strip("/") or "."
    directory = root if base == "." else root / base
    if rule.functions is None:
        return None
    try:
        sig = rule.functions.load()
    except Exception:                                   # noqa: BLE001
        return None
    exact = sig.application_hashes
    abstract = sig.abstract_set - sig.abstract_borrowed
    rels = store.select(directory, rule.include or DEFAULT_INCLUDE,
                        rule.exclude or DEFAULT_EXCLUDE) or []
    per_dir: Counter = Counter()
    total = everything = 0
    for rel in rels:
        if not store.analysed(rel):
            continue
        analysis = store.analysis(rel)
        everything += len(analysis.functions)
        held = (sum(1 for h in analysis.functions if h in exact)
                or sum(1 for h in analysis.abstract if h in abstract))
        if not held:
            continue
        total += held
        parent = PurePosixPath(rel).parent
        while str(parent) not in (base, ".", ""):      # each directory up to the base
            per_dir[str(parent)] += held
            parent = parent.parent
    if total < HOME_MIN_FUNCTIONS or total > OWN_SHARE * everything:
        return None
    return total, per_dir


def _identify_at(root: Path, engine: MatchEngine, rule: Rule, home: str,
                 claim: Finding) -> Optional[Finding]:
    directory = root / home
    found = engine._apply(root, directory, home, rule, read_manifest(directory))
    if found is None or found.identity_confidence < engine.min_confidence:
        return None
    found.evidence.append(Evidence(
        technique=Technique.OTHER, confidence=0.0,
        summary=(f"found at {claim.directory} by its functions; at least "
                 f"{HOME_SHARE:.0%} of them are in {home}, so the copy is reported "
                 "there"),
        locator=home))
    return found
