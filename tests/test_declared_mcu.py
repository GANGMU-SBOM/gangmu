"""MCU vendors' peripheral libraries read from their device headers' version macros."""

from pathlib import Path

from gangmu.declared_mcu import read_mcu_libraries
from gangmu.rules.loader import load_rules
from gangmu.scan import ScanOptions, scan

RULES = Path(__file__).parent / "fixtures" / "rules"


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


WCH = """/* Author : WCH  Version : V1.0.1 */
#define __CH32V30x_STDPERIPH_VERSION_MAIN   (0x03) /* [15:8] main version */
#define __CH32V30x_STDPERIPH_VERSION_SUB    (0x02) /* [7:0] sub version */
"""
NATIONS = """#define __N32G031_STDPERIPH_VERSION_MAIN (0x01)
#define __N32G031_STDPERIPH_VERSION_SUB1 (0x00)
#define __N32G031_STDPERIPH_VERSION_SUB2 (0x02)
#define __N32G031_STDPERIPH_VERSION_RC   (0x00)
"""
GEEHY = """#define __APM32F0_DEVICE_VERSION_MAIN   (0x01)
#define __APM32F0_DEVICE_VERSION_SUB1   (0x00)
#define __APM32F0_DEVICE_VERSION_SUB2   (0x03)
"""
ARTERY = """#define __AT32F435_437_LIBRARY_VERSION_MAJOR    (0x02)
#define __AT32F435_437_LIBRARY_VERSION_MIDDLE   (0x01)
#define __AT32F435_437_LIBRARY_VERSION_MINOR    (0x00)
"""
XHSC = """#define HC32_DDL_VERSION_MAIN           (0x01u)
#define HC32_DDL_VERSION_SUB1           (0x03u)
#define HC32_DDL_VERSION_SUB2           (0x01u)
"""
GIGADEVICE = """/*!
    \\file    gd32vf103.h
    \\version 2019-6-5, V1.0.0, firmware for GD32VF103
*/
"""
ST_SPL = """#define __STM32F10X_STDPERIPH_VERSION_MAIN   (0x03)
#define __STM32F10X_STDPERIPH_VERSION_SUB1   (0x05)
#define __STM32F10X_STDPERIPH_VERSION_SUB2   (0x00)
#define __STM32F1xx_CMSIS_VERSION_MAIN (0x04)
"""


def test_each_vendors_version_macros_are_read(tmp_path):
    _write(tmp_path / "wch/SRC/Peripheral/inc/ch32v30x.h", WCH)
    _write(tmp_path / "nations/firmware/CMSIS/device/n32g031.h", NATIONS)
    _write(tmp_path / "geehy/APM32F0xx_Library/Device/Geehy/APM32F0xx/Include/apm32f0xx.h",
           GEEHY)
    _write(tmp_path / "artery/AT32F435_437_Firmware_Library/libraries/cmsis/cm4/"
                      "device_support/at32f435_437.h", ARTERY)
    _write(tmp_path / "xhsc/hdsc32core/hc32_ddl.h", XHSC)
    _write(tmp_path / "gd/GD32VF103_standard_peripheral/gd32vf103.h", GIGADEVICE)
    _write(tmp_path / "st/Libraries/STM32F10x_StdPeriph_Driver/inc/stm32f10x.h", ST_SPL)
    found = {d.display_name: d for d in read_mcu_libraries(tmp_path)}
    got = {name: (d.version, d.directory.relative_to(tmp_path.resolve()).as_posix())
           for name, d in found.items()}
    assert got == {
        "WCH CH32V30x standard peripheral library": ("3.2", "wch/SRC/Peripheral"),
        "Nations N32G031 standard peripheral library": ("1.0.2", "nations/firmware/CMSIS/device"),
        "Geehy APM32F0 device support": ("1.0.3", "geehy/APM32F0xx_Library"),
        "Artery AT32F435_437 firmware library": ("2.1.0", "artery/AT32F435_437_Firmware_Library"),
        "XHSC HC32 driver library": ("1.3.1", "xhsc/hdsc32core"),
        "GigaDevice GD32VF103 standard peripheral library":
            ("1.0.0", "gd/GD32VF103_standard_peripheral"),
        "ST STM32F10x standard peripheral library":
            ("3.5.0", "st/Libraries/STM32F10x_StdPeriph_Driver"),
    }
    wch = found["WCH CH32V30x standard peripheral library"]
    assert wch.supplier.startswith("Nanjing Qinheng")
    assert wch.purl == "pkg:generic/wch/ch32v30x-standard-peripheral-library@3.2"


def test_a_header_without_the_macros_or_of_another_vendor_is_not_a_library(tmp_path):
    _write(tmp_path / "a/ch32v30x_conf.h", "#include \"ch32v30x.h\"\n")
    _write(tmp_path / "b/stm32f4xx.h", "#define __STM32F4xx_CMSIS_VERSION_MAIN (0x02)\n"
                                       "#define __STM32F4xx_CMSIS_VERSION_SUB1 (0x06)\n")
    _write(tmp_path / "c/mylib.h", WCH)                       # not a vendor header's name
    assert read_mcu_libraries(tmp_path) == []


def test_a_scan_reports_the_library_and_claims_its_drivers(tmp_path):
    lib = tmp_path / "EVT/SRC/Peripheral"
    _write(lib / "inc/ch32v30x.h", WCH)
    for name in ("gpio", "usart", "rcc"):
        _write(lib / f"src/ch32v30x_{name}.c",
               "/* Author : WCH  Copyright (c) 2021 Nanjing Qinheng Microelectronics */\n"
               f"int {name};\n")
    result = scan(tmp_path, load_rules(RULES), options=ScanOptions(loose=False))
    found = [f for f in result.findings if "CH32V30x" in f.upstream_name]
    assert len(found) == 1 and found[0].version == "3.2"
    assert found[0].directory == "EVT/SRC/Peripheral"
    assert not any(u.directory.startswith("EVT/SRC/Peripheral") for u in result.unknown)
