"""IDE projects used across Chinese chip vendors' SDKs: Eclipse CDT exclusions on linked
folders (MounRiver Studio, GD32 Embedded Builder, RT-Thread Studio), Keil and IAR group
exclusions and workspaces, T-Head CDK, SEGGER Embedded Studio, Renesas CS+, and the
components a Keil project takes from CMSIS packs."""

import base64
from pathlib import Path

from gangmu.build.projects import parse_project
from gangmu.declared_packs import read_keil_rte


def _write(path: Path, text: str = "int x;\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _names(paths):
    return sorted(p.name for p in paths)


# ------------------------------------------------------------------ Eclipse CDT

CPROJECT = """<?xml version="1.0" encoding="UTF-8"?>
<cproject><storageModule moduleId="org.eclipse.cdt.core.settings">
 <cconfiguration id="a"><storageModule moduleId="cdtBuildSystem">
  <configuration name="obj"><sourceEntries>
   <entry excluding="NetLib/eth_driver_MII.c|ETH_driver|Startup/startup_D8.S|**/legacy.c"
          kind="sourcePath" name=""/>
  </sourceEntries></configuration></storageModule></cconfiguration>
 <cconfiguration id="b"><storageModule moduleId="cdtBuildSystem">
  <configuration name="Release"><sourceEntries>
   <entry excluding="User/main.c" kind="sourcePath" name=""/>
  </sourceEntries></configuration></storageModule></cconfiguration>
</storageModule></cproject>
"""

DOT_PROJECT = """<projectDescription><name>DNS</name><linkedResources>
 <link><name>NetLib</name><type>2</type><location>PARENT-1-PROJECT_LOC/NetLib</location></link>
 <link><name>Startup</name><type>2</type><location>PARENT-1-PROJECT_LOC/SRC/Startup</location></link>
</linkedResources></projectDescription>
"""


def test_cdt_exclusions_name_linked_folders_by_their_link(tmp_path):
    project = tmp_path / "DNS"
    _write(project / ".project", DOT_PROJECT)
    _write(project / ".cproject", CPROJECT)
    _write(project / "DNS.wvproj", '{"version": "1.0"}')
    for f in ("User/main.c", "User/old/legacy.c", "ETH_driver/eth.c"):
        _write(project / f)
    for f in ("NetLib/eth_driver_MII.c", "NetLib/eth_driver_RMII.c",
              "SRC/Startup/startup_D8.S", "SRC/Startup/startup.S"):
        _write(tmp_path / f)
    for target in (project, project / "DNS.wvproj"):      # the directory, or MounRiver's file
        parsed = parse_project(target)
        assert parsed.configuration == "obj"               # the first one, alone
        assert _names(parsed.sources) == ["eth_driver_RMII.c", "main.c", "startup.S"]
        assert _names(parsed.excluded) == ["eth.c", "eth_driver_MII.c", "legacy.c",
                                           "startup_D8.S"]


# ------------------------------------------------------------------ Keil and IAR

UVPROJX = """<Project><Targets><Target><TargetName>app</TargetName><Groups>
 <Group><GroupName>on</GroupName><Files>
  <File><FileName>a.c</FileName><FilePath>.\\src\\a.c</FilePath></File>
  <File><FileName>b.c</FileName><FilePath>.\\src\\b.c</FilePath>
   <FileOption><CommonProperty><IncludeInBuild>0</IncludeInBuild></CommonProperty></FileOption></File>
 </Files></Group>
 <Group><GroupName>off</GroupName>
  <GroupOption><CommonProperty><IncludeInBuild>0</IncludeInBuild></CommonProperty></GroupOption>
  <Files>
   <File><FileName>c.c</FileName><FilePath>.\\src\\c.c</FilePath>
    <FileOption><CommonProperty><IncludeInBuild>2</IncludeInBuild></CommonProperty></FileOption></File>
   <File><FileName>d.c</FileName><FilePath>.\\src\\d.c</FilePath>
    <FileOption><CommonProperty><IncludeInBuild>1</IncludeInBuild></CommonProperty></FileOption></File>
  </Files></Group>
</Groups></Target></Targets>
<RTE><components>
 <component Cclass="Device" Cgroup="Startup" Cvendor="GigaDevice" Cversion="3.0.3">
  <package name="GD32F4xx_DFP" vendor="GigaDevice" version="3.0.3"/></component>
 <component Cclass="CMSIS" Cgroup="CORE" Cvendor="ARM" Cversion="5.6.0">
  <package name="CMSIS" vendor="ARM" version="5.9.0"/></component>
</components></RTE></Project>
"""


def test_a_keil_group_left_out_takes_its_files_unless_they_say_otherwise(tmp_path):
    _write(tmp_path / "app.uvprojx", UVPROJX)
    for f in "abcd":
        _write(tmp_path / f"src/{f}.c")
    parsed = parse_project(tmp_path / "app.uvprojx")
    assert _names(parsed.sources) == ["a.c", "d.c"]
    assert _names(parsed.excluded) == ["b.c", "c.c"]


EWP = """<project><configuration><name>Debug</name></configuration>
<configuration><name>Release</name></configuration>
<group><name>drivers</name><excluded><configuration>Debug</configuration></excluded>
 <file><name>$PROJ_DIR$\\drv.c</name></file>
 <group><name>inner</name><file><name>$PROJ_DIR$\\inner.c</name></file></group>
</group>
<file><name>$PROJ_DIR$\\main.c</name></file>
</project>
"""


def test_an_iar_group_excluded_from_a_configuration_takes_its_files(tmp_path):
    _write(tmp_path / "app.ewp", EWP)
    for f in ("drv.c", "inner.c", "main.c"):
        _write(tmp_path / f)
    debug = parse_project(tmp_path / "app.ewp")
    assert _names(debug.sources) == ["main.c"]
    assert _names(debug.excluded) == ["drv.c", "inner.c"]
    release = parse_project(tmp_path / "app.ewp", "Release")
    assert _names(release.sources) == ["drv.c", "inner.c", "main.c"]


def test_a_workspace_is_all_of_its_projects(tmp_path):
    _write(tmp_path / "boot/boot.uvprojx", UVPROJX)
    for f in "abcd":
        _write(tmp_path / f"boot/src/{f}.c")
    _write(tmp_path / "app/app.ewp", EWP)
    for f in ("drv.c", "inner.c", "main.c"):
        _write(tmp_path / f"app/{f}")
    _write(tmp_path / "all.uvmpw", "<ProjectWorkspace><project><PathAndName>.\\boot\\boot.uvprojx"
                                   "</PathAndName></project></ProjectWorkspace>")
    _write(tmp_path / "all.eww", "<workspace><project><path>$WS_DIR$\\app\\app.ewp</path>"
                                 "</project><project><path>$WS_DIR$\\gone.ewp</path></project>"
                                 "</workspace>")
    keil = parse_project(tmp_path / "all.uvmpw")
    assert keil.kind == "workspace" and _names(keil.sources) == ["a.c", "d.c"]
    iar = parse_project(tmp_path / "all.eww")
    assert _names(iar.sources) == ["main.c"]
    assert any("gone.ewp" in n and "not on disk" in n for n in iar.notes)


def test_keil_rte_components_are_declared_once_per_project_directory(tmp_path):
    _write(tmp_path / "bsp/project.uvprojx", UVPROJX)
    _write(tmp_path / "bsp/template.uvprojx", UVPROJX)
    found = {d.name: d for d in read_keil_rte(tmp_path)}
    assert set(found) == {"GigaDevice::Device:Startup", "ARM::CMSIS:CORE"}
    gd = found["GigaDevice::Device:Startup"]
    assert (gd.version, gd.supplier, gd.manifest_only) == ("3.0.3", "GigaDevice", True)
    assert "GigaDevice.GD32F4xx_DFP 3.0.3" in gd.description


# ------------------------------------------------------------------ CDK

CDKPROJ = """<Project Name="spi" Version="1" Language="C">
 <VirtualDirectory Name="board">
  <File Name="../../board/board_init.c"><FileOption/></File>
  <File Name="../../board/gcc_csky.ld"/>
  <VirtualDirectory Name="drv"><File Name="$(ProjectPath)/../../drv/spi.c"/></VirtualDirectory>
 </VirtualDirectory>
 <File Name="main.c"/>
 <BuildConfigs><BuildConfig Name="BuildSet"/></BuildConfigs>
</Project>
"""


def test_a_cdk_project_lists_its_files(tmp_path):
    project = tmp_path / "proj/CDK"
    _write(project / "spi.cdkproj", CDKPROJ)
    for f in ("board/board_init.c", "board/gcc_csky.ld", "drv/spi.c"):
        _write(tmp_path / f)
    _write(project / "main.c")
    parsed = parse_project(project)
    assert parsed.kind == "cdk" and parsed.configuration == "BuildSet"
    assert _names(parsed.sources) == ["board_init.c", "main.c", "spi.c"]


# ------------------------------------------------------------------ SEGGER Embedded Studio

EMPROJECT = """<!DOCTYPE CrossStudio_Project_File>
<solution Name="app" version="2">
 <project Name="app">
  <configuration Name="Common" c_user_include_directories="$(PackagesDir)/CMSIS"/>
  <folder Name="Application">
   <file file_name="../main.c"/>
   <file file_name="$(ProjectDir)/../old.c">
    <configuration Name="Debug" build_exclude_from_build="Yes"/>
   </file>
   <file file_name="$(StudioDir)/source/thumb_crt0.s"/>
  </folder>
  <folder Name="SDK" path="../sdk" recurse="Yes" filter="*.c;*.h" exclude="*_test.c"/>
  <folder Name="Unused">
   <configuration Name="Common" build_exclude_from_build="Yes"/>
   <file file_name="../unused.c"/>
  </folder>
 </project>
 <configuration Name="Debug"/>
 <configuration Name="Release"/>
</solution>
"""


def test_a_segger_embedded_studio_project(tmp_path):
    project = tmp_path / "ses"
    _write(project / "app.emProject", EMPROJECT)
    for f in ("main.c", "old.c", "unused.c", "sdk/a.c", "sdk/deep/b.c", "sdk/a_test.c"):
        _write(tmp_path / f)
    parsed = parse_project(project)
    assert parsed.kind == "ses" and parsed.configuration == "Debug"
    assert _names(parsed.sources) == ["a.c", "b.c", "main.c"]
    assert _names(parsed.excluded) == ["old.c", "unused.c"]
    release = parse_project(project / "app.emProject", "Release")
    assert "old.c" in _names(release.sources)


# ------------------------------------------------------------------ Renesas CS+

def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-16-le")).decode()


MTPJ = f"""<CubeSuiteProject><Class Guid="x">
 <Instance Guid="f1"><Name>main.c</Name><Type>File</Type><RelativePath>main.c</RelativePath></Instance>
 <Instance Guid="f2"><Name>aes.c</Name><Type>File</Type><RelativePath>..\\lib\\aes.c</RelativePath></Instance>
 <Instance Guid="f3"><Name>old.c</Name><Type>File</Type><RelativePath>old.c</RelativePath></Instance>
 <Instance Guid="f4"><Name>cfg.h</Name><Type>File</Type><RelativePath>cfg.h</RelativePath></Instance>
 <Instance Guid="tool">
  <BuildModeCount>2</BuildModeCount>
  <BuildMode0>{_b64("DefaultBuild")}</BuildMode0><BuildMode1>{_b64("Release")}</BuildMode1>
  <CurrentBuildMode>DefaultBuild</CurrentBuildMode>
  <SourceItemGuid0>f1</SourceItemGuid0><SourceItemGuid1>f2</SourceItemGuid1>
  <SourceItemGuid2>f3</SourceItemGuid2>
 </Instance>
 <Instance Guid="opts">
  <SourceItem2-BuildingTarget-0>False</SourceItem2-BuildingTarget-0>
  <SourceItem1-BuildingTarget-1>False</SourceItem1-BuildingTarget-1>
 </Instance>
</Class></CubeSuiteProject>
"""


def test_a_renesas_cs_plus_project(tmp_path):
    _write(tmp_path / "rx/app.mtpj", MTPJ)
    for f in ("rx/main.c", "lib/aes.c", "rx/old.c", "rx/cfg.h"):
        _write(tmp_path / f)
    parsed = parse_project(tmp_path / "rx")
    assert parsed.kind == "cs+" and parsed.configuration == "DefaultBuild"
    assert _names(parsed.sources) == ["aes.c", "main.c"]
    assert _names(parsed.excluded) == ["old.c"]
    release = parse_project(tmp_path / "rx/app.mtpj", "Release")
    assert _names(release.sources) == ["main.c", "old.c"]
