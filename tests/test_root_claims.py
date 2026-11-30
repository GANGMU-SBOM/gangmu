"""Claims on the scan root made by function containment: the release a component's own
files state outweighs a range read off the whole tree, and with build facts a root
claim that only an unbuilt copy makes is not in the SBOM."""

from dataclasses import replace
from pathlib import Path

from gangmu.build.facts import BuildFacts
from gangmu.model import Finding
from gangmu.rules.loader import load_rules
from gangmu.scan import _drop_root_claims_of_unbuilt_copies, _drop_shadowing_ancestors

RULES = Path(__file__).parent / "fixtures" / "rules"


def _finding(directory, version, source, identity=0.95, version_confidence=0.85):
    return Finding(directory=directory, rule_id="test/tinynet", upstream_name="tinynet",
                   version=version, version_source=source,
                   identity_confidence=identity, version_confidence=version_confidence)


def test_a_stated_release_outweighs_a_range_the_tree_reads_as():
    outer = _finding(".", "2.1.0~2.1.3", "functions", version_confidence=0.88)
    inner = _finding("libraries/3rdparty/tinynet/src", "2.2.0", "probe")
    assert _drop_shadowing_ancestors([outer, inner]) == [inner]


def test_a_root_that_pins_a_release_is_not_traded_for_an_inner_range():
    outer = _finding(".", "2.2.0", "anchor", version_confidence=0.95)
    inner = _finding("lib/tinynet", "2.1.0~2.1.3", "functions", version_confidence=0.80)
    assert outer in _drop_shadowing_ancestors([outer, inner])


def _tree(tmp_path):
    for rel in ("libs/tinynet/src/core.c", "libs/tinynet/include/tinynet/version.h",
                "app/main.c"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("int x;\n")
    rule = next(iter(load_rules(RULES)))
    return replace(rule, marker_files=("src/core.c", "include/tinynet/version.h"))


def test_a_root_claim_only_an_unbuilt_copy_makes_is_dropped(tmp_path):
    rule = _tree(tmp_path)
    facts = BuildFacts(root=tmp_path, compiled={(tmp_path / "app/main.c").resolve()})
    root_claim = _finding(".", "1.4.0~1.4.2", "functions")
    kept, dropped = _drop_root_claims_of_unbuilt_copies(tmp_path.resolve(), [root_claim],
                                                        [rule], facts)
    assert kept == [] and dropped == [("tinynet", "libs/tinynet")]


def test_a_root_claim_stays_when_a_copy_is_built(tmp_path):
    rule = _tree(tmp_path)
    built = (tmp_path / "libs/tinynet/src/core.c").resolve()
    facts = BuildFacts(root=tmp_path, compiled={built})
    root_claim = _finding(".", "1.4.0~1.4.2", "functions")
    kept, dropped = _drop_root_claims_of_unbuilt_copies(tmp_path.resolve(), [root_claim],
                                                        [rule], facts)
    assert kept == [root_claim] and dropped == []


def test_a_claim_on_a_vendor_sdk_around_an_unbuilt_copy_is_dropped(tmp_path):
    # FatFs in the nRF5 SDK of a project that never mounts a file system: the SDK's
    # other files are built, so the SDK directory itself has compiled sources.
    rule = _tree(tmp_path)
    (tmp_path / "libs/board.c").write_text("int b;\n")
    facts = BuildFacts(root=tmp_path, compiled={(tmp_path / "libs/board.c").resolve()})
    sdk_claim = _finding("libs", "1.4.0~1.4.2", "functions")
    kept, dropped = _drop_root_claims_of_unbuilt_copies(tmp_path.resolve(), [sdk_claim],
                                                        [rule], facts)
    assert kept == [] and dropped == [("tinynet", "libs/tinynet")]


def test_a_claim_on_the_copy_itself_is_kept(tmp_path):
    rule = _tree(tmp_path)
    facts = BuildFacts(root=tmp_path, compiled={(tmp_path / "app/main.c").resolve()})
    own = _finding("libs/tinynet", "1.4.0~1.4.2", "functions")
    kept, _ = _drop_root_claims_of_unbuilt_copies(tmp_path.resolve(), [own], [rule], facts)
    assert kept == [own]
