"""The big MCU vendors' IDEs and configurators: MPLAB X and Microchip Studio projects,
and the SDK releases STM32CubeMX, TI SysConfig, Silicon Labs, ModusToolbox, MCUXpresso
and Atmel Studio record."""

from pathlib import Path

from gangmu.build.projects import parse_project
from gangmu.declared_tools import read_vendor_tools


def _write(path: Path, text: str = "int x;\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _names(paths):
    return sorted(p.name for p in paths)


MPLABX = """<configurationDescriptor version="65">
 <logicalFolder name="root" displayName="root" projectFiles="true">
  <logicalFolder name="SourceFiles" displayName="Source Files" projectFiles="true">
   <itemPath>main.c</itemPath>
   <itemPath>../Drivers/uart.c</itemPath>
   <itemPath>../Drivers/old_uart.c</itemPath>
   <itemPath>../Drivers/uart.h</itemPath>
  </logicalFolder>
 </logicalFolder>
 <confs>
  <conf name="default" type="2">
   <item path="../Drivers/old_uart.c" ex="true" overriding="false"/>
  </conf>
  <conf name="legacy" type="2"/>
 </confs>
</configurationDescriptor>
"""


def test_an_mplab_x_project_and_its_exclusions(tmp_path):
    project = tmp_path / "app.X"
    _write(project / "nbproject/configurations.xml", MPLABX)
    for f in ("app.X/main.c", "Drivers/uart.c", "Drivers/old_uart.c", "Drivers/uart.h"):
        _write(tmp_path / f)
    for target in (project, project / "nbproject/configurations.xml"):
        parsed = parse_project(target)
        assert parsed.kind == "mplabx" and parsed.configuration == "default"
        assert _names(parsed.sources) == ["main.c", "uart.c"]
        assert _names(parsed.excluded) == ["old_uart.c"]
    assert "old_uart.c" in _names(parse_project(project, "legacy").sources)


CPROJ = """<Project DefaultTargets="Build" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
 <PropertyGroup><ToolchainName>com.Atmel.AVRGCC8</ToolchainName>
  <AsfVersion>3.1.3</AsfVersion><AsfFrameworkConfig><framework-data/></AsfFrameworkConfig>
 </PropertyGroup>
 <ItemGroup>
  <Compile Include="main.c"><SubType>compile</SubType></Compile>
  <Compile Include="src\\usb.c"><SubType>compile</SubType></Compile>
  <Compile Include="src\\usb.h"><SubType>compile</SubType></Compile>
  <None Include="notes.txt"/>
 </ItemGroup>
</Project>
"""


def test_a_microchip_studio_project_and_its_asf_release(tmp_path):
    _write(tmp_path / "fw/fw.cproj", CPROJ)
    for f in ("main.c", "src/usb.c", "src/usb.h", "notes.txt"):
        _write(tmp_path / "fw" / f)
    parsed = parse_project(tmp_path / "fw")
    assert parsed.kind == "microchip-studio" and _names(parsed.sources) == ["main.c", "usb.c"]
    asf = [d for d in read_vendor_tools(tmp_path) if d.name == "Atmel Software Framework"]
    assert [(d.version, d.supplier, d.manifest_only) for d in asf] == [
        ("3.1.3", "Microchip", True)]


IOC = """#MicroXplorer Configuration settings - do not modify
Mcu.Family=STM32F4
Mcu.IP0=FATFS
Mcu.IP1=FREERTOS
Mcu.IP2=RCC
Mcu.UserName=STM32F411RETx
ProjectManager.FirmwarePackage=STM32Cube FW_F4 V1.27.1
ProjectManager.TargetToolchain=MDK-ARM V5.32
"""


def test_stm32cubemx_states_the_firmware_package_and_its_middleware(tmp_path):
    _write(tmp_path / "board/board.ioc", IOC)
    found = {d.name: d for d in read_vendor_tools(tmp_path)}
    assert set(found) == {"STM32CubeF4", "FatFs", "FreeRTOS-Kernel"}
    cube = found["STM32CubeF4"]
    assert (cube.version, cube.supplier) == ("1.27.1", "STMicroelectronics")
    assert found["FatFs"].version is None and "FW_F4 V1.27.1" in found["FatFs"].description
    # once CubeMX generated FreeRTOS into the tree, the rules read its release instead
    _write(tmp_path / "board/Middlewares/Third_Party/FreeRTOS/Source/tasks.c")
    assert "FreeRTOS-Kernel" not in {d.name for d in read_vendor_tools(tmp_path)}


def test_ti_sysconfig_silicon_labs_and_nxp_sdks(tmp_path):
    _write(tmp_path / "ti/app.syscfg", """/**
 * These arguments were used when this file was generated.
 * @cliArgs --board "/ti/boards/CC26X2R1_LAUNCHXL" --rtos "tirtos7" --product "simplelink_cc13xx_cc26xx_sdk@6.40.00.13"
 * @versions {"tool":"1.15.0+2826"}
 */
const GPIO = scripting.addModule("/ti/drivers/GPIO");
""")
    _write(tmp_path / "silabs/app.slcp", "project_name: app\nsdk:\n  id: simplicity_sdk\n"
                                         "  version: 2025.6.2\ncomponent:\n  - id: freertos\n")
    _write(tmp_path / "silabs2/old.slcp", "sdk: {id: gecko_sdk, version: 4.4.0}\n")
    _write(tmp_path / "nxp/SDK_2_14_0_FRDM-K64F_manifest_v3_13.xml",
           '<manifest><ksdk id="MCUXpresso2140" name="MCUXpresso2140" version="2.14.0"/>'
           '</manifest>')
    _write(tmp_path / "nxp/devices/MK64F12/fsl_device_registers.h")
    found = {d.name: d for d in read_vendor_tools(tmp_path)}
    assert found["TI simplelink_cc13xx_cc26xx_sdk"].version == "6.40.00.13"
    assert found["Silicon Labs Simplicity SDK"].version == "2025.6.2"
    assert found["Silicon Labs Gecko SDK"].version == "4.4.0"
    nxp = found["NXP MCUXpresso SDK"]
    assert nxp.version == "2.14.0" and not nxp.manifest_only     # the SDK itself is here


def test_modustoolbox_libraries_and_a_vendor_branch(tmp_path):
    _write(tmp_path / "app/deps/mtb-pdl-cat1.mtb",
           "https://github.com/Infineon/mtb-pdl-cat1#release-v3.4.0#$$ASSET_REPO$$/x\n")
    _write(tmp_path / "app/deps/mcuboot.mtb",
           "https://github.com/mcu-tools/mcuboot#v1.9.1-cypress#$$ASSET_REPO$$/mcuboot\n")
    _write(tmp_path / "app/libs/mtb-pdl-cat1/drivers/cy_gpio.c")
    found = {d.name: d for d in read_vendor_tools(tmp_path)}
    pdl = found["mtb-pdl-cat1"]
    assert (pdl.version, pdl.version_is_upstream, pdl.manifest_only) == ("3.4.0", True, False)
    assert pdl.purl == "pkg:github/infineon/mtb-pdl-cat1@3.4.0"
    boot = found["mcuboot"]
    assert (boot.version, boot.version_is_upstream) == ("v1.9.1-cypress", False)


def test_nothing_is_read_from_unrelated_files(tmp_path):
    _write(tmp_path / "a/settings.ioc", "key=value\n")
    _write(tmp_path / "b/random.syscfg", "const x = 1;\n")
    _write(tmp_path / "c/lib.mtb", "https://github.com/x/y#v1.0.0#path\n")  # not in deps/
    _write(tmp_path / "d/AndroidManifest.xml", "<manifest/>")
    assert read_vendor_tools(tmp_path) == []
