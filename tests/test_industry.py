"""Automotive, aerospace and industrial toolchains: Green Hills MULTI projects, AUTOSAR
basic-software modules (BSW module descriptions, EB tresos, Vector DaVinci), the
VxWorks release a Wind River project targets, and SylixOS."""

from pathlib import Path

from gangmu.build.projects import parse_project
from gangmu.declared_autosar import read_automotive
from gangmu.declared_sdk import read_vendor_sdks


def _write(path: Path, text: str = "int x;\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _names(paths):
    return sorted(p.name for p in paths)


def test_a_green_hills_workspace_and_its_subprojects(tmp_path):
    build = tmp_path / "green"
    _write(build / "workspace.gpj", """#!gbuild
macro __TOOLS_PATH=C:\\ghs\\comp_201313A
primaryTarget=mips_standalone.tgt
#component top_level_project
[Project]
\t-DTX_THREAD_SMP_MAX_CORES=6
\t:sourceDir=.
demo.gpj\t\t[Program]
lib/tx.gpj\t\t[Library]
missing.gpj\t\t[Library]
readme.txt\t\t[Text]
""")
    _write(build / "demo.gpj", "#!gbuild\n[Program]\n\t-o demo.elf\ndemo.c\nstart.mip\n"
                               "$__TOOLS_PATH\\lib\\crt0.s\n")
    _write(build / "lib/tx.gpj", "#!gbuild\n[Library]\n:sourceDir=../../common/src\n"
                                 "tx_api.h\ntx_thread_create.c\n")
    for f in ("green/demo.c", "green/start.mip", "common/src/tx_thread_create.c"):
        _write(tmp_path / f)
    parsed = parse_project(build / "workspace.gpj")
    assert parsed.kind == "ghs"
    # the tools path is the compiler's, macro or not: its crt0 is not the project's
    assert _names(parsed.sources) == ["demo.c", "start.mip", "tx_thread_create.c"]
    assert any("missing.gpj" in n for n in parsed.notes)


BSWMD = """<?xml version="1.0" encoding="UTF-8"?>
<AUTOSAR xmlns="http://autosar.org/schema/r4.0"><AR-PACKAGES><AR-PACKAGE>
 <SHORT-NAME>MICROSAR</SHORT-NAME><AR-PACKAGES><AR-PACKAGE><SHORT-NAME>Can_Flexcan3</SHORT-NAME>
 <ELEMENTS><BSW-IMPLEMENTATION>
  <SHORT-NAME>Can_Impl</SHORT-NAME><PROGRAMMING-LANGUAGE>C</PROGRAMMING-LANGUAGE>
  <SW-VERSION>6.06.02</SW-VERSION><VENDOR-ID>30</VENDOR-ID>
  <AR-RELEASE-VERSION>4.00.03</AR-RELEASE-VERSION>
  <BEHAVIOR-REF DEST="BSW-INTERNAL-BEHAVIOR">/MICROSAR/Can_ib/BswModuleDescriptions/Can/Can_Behavior</BEHAVIOR-REF>
 </BSW-IMPLEMENTATION></ELEMENTS></AR-PACKAGE></AR-PACKAGES></AR-PACKAGE></AR-PACKAGES></AUTOSAR>
"""


def test_autosar_bsw_modules_are_read_from_their_descriptions(tmp_path):
    _write(tmp_path / "SIP/Components/Can/BSWMD/Can_bswmd.arxml", BSWMD)
    _write(tmp_path / "SIP/Components/Can/Implementation/Can.c")
    # the same module again, generated into a configuration: one module, one entry
    _write(tmp_path / "Config/GenData/Can_bswmd.arxml", BSWMD)
    # a generator's template is not a module
    _write(tmp_path / "plugin/generate_swcd/Gpt_BSWMD.arxml",
           BSWMD.replace("6.06.02", '[!"$moduleSoftwareVer"!]').replace("/Can/", "/Gpt/"))
    found = read_automotive(tmp_path)
    assert [(d.display_name, d.version) for d in found] == [
        ("AUTOSAR Can (Vector Informatik)", "6.06.02")]
    can = found[0]
    assert not can.manifest_only and can.directory == (tmp_path / "SIP/Components/Can").resolve()
    assert "AUTOSAR 4.00.03" in can.description


def test_eb_tresos_plugins_davinci_and_wind_river(tmp_path):
    _write(tmp_path / "plugins/Can_TI/plugin.xml", """<?xml version="1.0"?>
<plugin><extension point="dreisoft.tresos.launcher2.plugin.module" id="Can_ModuleId" name="Can">
 <module id="Can_F29" label="Can" copyright="(c) 2024 Texas Instruments Incorporated"
   swVersionMajor="4" swVersionMinor="1" swVersionPatch="1"
   relVersionPrefix="AUTOSAR" relVersionMajor="4" relVersionMinor="3" relVersionPatch="1"
   categoryType="Can" categoryLayer="MCAL"/>
</extension></plugin>""")
    _write(tmp_path / "ecu/Demo.dpa", """<?xml version="1.0"?>
<ProjectAssistant Version="5.20.35"><Environment><SipIds><SipId>CBD1900770_D01</SipId>
</SipIds></Environment></ProjectAssistant>""")
    _write(tmp_path / "vx/.wrproject", """<?xml version="1.0"?>
<wrxml><properties platform="VxWorks" platform_name="vxworks-6.9" root="1"
  type="DownloadableKernelModuleProject"/></wrxml>""")
    found = {d.name: d for d in read_automotive(tmp_path)}
    can = found["AUTOSAR Can"]
    assert (can.version, can.supplier) == ("4.1.1", "Texas Instruments Incorporated")
    assert "MCAL" in can.description and "AUTOSAR 4.3.1" in can.description
    sip = found["Vector MICROSAR SIP CBD1900770_D01"]
    assert not sip.version_is_upstream
    vx = found["VxWorks"]
    assert vx.version == "6.9" and vx.cpe == "cpe:2.3:o:windriver:vxworks:6.9:*:*:*:*:*:*:*"


def test_sylixos_states_its_kernel_release(tmp_path):
    base = tmp_path / "sylixos_base/libsylixos"
    _write(base / "SylixOS/kernel/include/k_kernel.h",
           "#define __SYLIXOS_VERSION               __SYLIXOS_MAKEVER(1, 8, 3)\n"
           '#define __SYLIXOS_RELSTR                "Octopus"\n')
    _write(base / "SylixOS/kernel/core/_KernelInit.c")
    found = [d for d in read_vendor_sdks(tmp_path) if d.name == "SylixOS"]
    assert [(d.version, d.directory) for d in found] == [("1.8.3", base.resolve())]


def test_nothing_is_read_from_ordinary_eclipse_plugins_or_arxml(tmp_path):
    _write(tmp_path / "eclipse/plugin.xml", "<plugin><extension point='x'/></plugin>")
    _write(tmp_path / "sys/System.arxml", "<AUTOSAR><AR-PACKAGES/></AUTOSAR>")
    _write(tmp_path / "w/.wrproject", "<wrxml><properties platform_name='linux'/></wrxml>")
    assert read_automotive(tmp_path) == []
