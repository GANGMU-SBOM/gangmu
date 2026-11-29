"""Renesas projects: e2 studio's linked resources through path variables, and the
FSP configuration and release of an RA project."""

from pathlib import Path

from gangmu.build.projects import parse_project
from gangmu.declared_renesas import read_renesas_fsp
from gangmu.rules.loader import load_rules
from gangmu.scan import ScanOptions, scan

RULES = Path(__file__).parent / "fixtures" / "rules"

DOT_PROJECT = """<?xml version="1.0" encoding="UTF-8"?>
<projectDescription>
  <name>aws_demos</name>
  <linkedResources>
    <link><name>application_code</name><type>2</type>
      <locationURI>SMC_ROOT/application_code</locationURI></link>
    <link><name>main.c</name><type>1</type>
      <locationURI>MCU_ROOT/demos/main.c</locationURI></link>
    <link><name>old</name><type>2</type>
      <locationURI>PARENT-1-PROJECT_LOC/old</locationURI></link>
    <link><name>vfolder</name><type>2</type>
      <locationURI>virtual:/virtual</locationURI></link>
    <link><name>elsewhere</name><type>2</type>
      <locationURI>WORKSPACE_SDK/lib</locationURI></link>
  </linkedResources>
  <variableList>
    <variable><name>MCU_ROOT</name><value>$%7BPARENT-2-PROJECT_LOC%7D</value></variable>
    <variable><name>SMC_ROOT</name><value>$%7BMCU_ROOT%7D/boards/kit</value></variable>
  </variableList>
</projectDescription>
"""


def _write(path: Path, text: str = "int x;\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def test_e2_studio_links_through_nested_url_encoded_path_variables(tmp_path):
    project = tmp_path / "projects" / "e2studio"
    _write(project / ".project", DOT_PROJECT)
    _write(project / "src" / "local.c")
    app = _write(tmp_path / "boards" / "kit" / "application_code" / "app.c")
    main = _write(tmp_path / "demos" / "main.c")
    old = _write(tmp_path / "projects" / "old" / "legacy.c")
    _write(tmp_path / "demos" / "unlinked.c")
    parsed = parse_project(project)
    names = {p.name for p in parsed.sources}
    assert {app.name, main.name, old.name, "local.c"} <= names
    assert "unlinked.c" not in names
    assert any("WORKSPACE_SDK" in n for n in parsed.notes)
    assert not any("do not exist" in n for n in parsed.notes)


CONFIGURATION = """<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<raConfiguration version="7">
  <generalSettings>
    <option key="#Board#" value="board.ra6m4ek" />
    <option key="#FSPVersion#" value="6.6.0" />
  </generalSettings>
  <raComponentSelection>
    <component class="Mbed" group="Library" subgroup="LittleFS" variant="" vendor="Arm" version="2.2.1+renesas.1.fsp.6.6.0"/>
    <component class="CMSIS" group="Main" subgroup="CoreM" variant="" vendor="Arm" version="6.1.0+fsp.6.6.0"/>
    <component class="PSA" group="Crypto" subgroup="mbedCrypto" variant="" vendor="Arm" version="3.6.6+renesas.1.fsp.6.6.0"/>
    <component class="RTOS" group="FreeRTOS" subgroup="all" variant="" vendor="AWS" version="11.1.0+fsp.6.6.0"/>
    <component class="Heaps" group="FreeRTOS" subgroup="heap_4" variant="" vendor="AWS" version="11.1.0+fsp.6.6.0"/>
    <component class="Libraries" group="FreeRTOS_Plus" subgroup="FreeRTOS_Plus_FAT" variant="" vendor="AWS" version="6.6.0"/>
    <component class="HAL Drivers" group="all" subgroup="r_ioport" variant="" vendor="Renesas" version="6.6.0"/>
  </raComponentSelection>
</raConfiguration>
"""

FSP_VERSION_H = """/* SPDX-License-Identifier: BSD-3-Clause */
#define FSP_VERSION_MAJOR (6U)
#define FSP_VERSION_MINOR (6U)
#define FSP_VERSION_PATCH (1U)
#define FSP_VERSION_STRING          ("6.6.1")
"""


def _by_name(decls):
    return {d.name: d for d in decls}


def test_an_ungenerated_ra_project_is_read_from_its_configuration(tmp_path):
    _write(tmp_path / "configuration.xml", CONFIGURATION)
    found = _by_name(read_renesas_fsp(tmp_path))
    assert set(found) == {"Renesas FSP", "littlefs", "Arm CMSIS-Core (CMSIS 6)", "Mbed TLS",
                          "FreeRTOS-Kernel", "AWS FreeRTOS_Plus FreeRTOS_Plus_FAT"}
    fsp = found["Renesas FSP"]
    assert (fsp.version, fsp.manifest_only, fsp.license) == ("6.6.0", True, "BSD-3-Clause")
    assert fsp.purl == "pkg:github/renesas/fsp@6.6.0"
    # a pack whose number is the upstream release
    assert (found["Mbed TLS"].version, found["Mbed TLS"].version_is_upstream) == ("3.6.6", True)
    assert found["FreeRTOS-Kernel"].version == "11.1.0"
    # the LittleFS pack 2.2.1 carries littlefs 2.9: its number is the pack's
    lfs = found["littlefs"]
    assert (lfs.version, lfs.version_is_upstream) == ("2.2.1+renesas.1.fsp.6.6.0", False)
    assert lfs.purl.startswith("pkg:generic/renesas-fsp/littlefs@")
    assert "not necessarily the upstream release" in lfs.description
    # a version that is only the FSP release says nothing of the component
    assert found["AWS FreeRTOS_Plus FreeRTOS_Plus_FAT"].version is None


def test_a_generated_project_takes_the_fsp_release_from_its_header(tmp_path):
    _write(tmp_path / "configuration.xml", CONFIGURATION)
    _write(tmp_path / "ra/fsp/inc/fsp_version.h", FSP_VERSION_H)
    _write(tmp_path / "ra/fsp/src/r_ioport/r_ioport.c")
    _write(tmp_path / "ra/arm/littlefs/lfs.c")
    found = _by_name(read_renesas_fsp(tmp_path))
    fsp = found["Renesas FSP"]
    assert (fsp.version, fsp.directory, fsp.manifest_only) == \
        ("6.6.1", (tmp_path / "ra/fsp").resolve(), False)
    assert fsp.source == "ra/fsp/inc/fsp_version.h"
    assert found["littlefs"].directory == (tmp_path / "ra/arm/littlefs").resolve()
    assert not found["littlefs"].manifest_only
    assert found["Mbed TLS"].manifest_only            # selected, not generated here
    assert sum(1 for d in read_renesas_fsp(tmp_path) if d.name == "Renesas FSP") == 1


def test_the_fsp_tree_without_a_configuration_is_still_fsp(tmp_path):
    _write(tmp_path / "ra/fsp/inc/fsp_version.h", FSP_VERSION_H.replace(
        '#define FSP_VERSION_STRING          ("6.6.1")\n', ""))
    _write(tmp_path / "ra/fsp/src/bsp/bsp.c")
    found = read_renesas_fsp(tmp_path)
    assert [(d.name, d.version) for d in found] == [("Renesas FSP", "6.6.1")]


def test_another_tools_configuration_xml_is_not_read(tmp_path):
    _write(tmp_path / "configuration.xml", "<configuration><option key='#FSPVersion#' "
                                           "value='1.0'/></configuration>")
    assert read_renesas_fsp(tmp_path) == []


def test_a_scan_reports_fsp_and_claims_its_drivers(tmp_path):
    _write(tmp_path / "configuration.xml", CONFIGURATION)
    _write(tmp_path / "ra/fsp/inc/fsp_version.h", FSP_VERSION_H)
    for driver in ("r_ioport", "r_sci_uart", "r_gpt"):
        _write(tmp_path / f"ra/fsp/src/{driver}/{driver}.c",
               "/* Copyright (c) Renesas Electronics Corporation\n"
               " * SPDX-License-Identifier: BSD-3-Clause */\nint " + driver + ";\n")
    result = scan(tmp_path, load_rules(RULES), options=ScanOptions(loose=False))
    fsp = [f for f in result.findings if f.upstream_name == "Renesas FSP"]
    assert len(fsp) == 1 and fsp[0].directory == "ra/fsp" and fsp[0].version == "6.6.1"
    assert fsp[0].supplier == "Renesas Electronics Corporation"
    assert not any(u.directory.startswith("ra/fsp") for u in result.unknown)
    lfs = [f for f in result.findings if f.upstream_name == "littlefs"]
    assert len(lfs) == 1 and lfs[0].cpe is None       # a pack number gets no upstream CPE
