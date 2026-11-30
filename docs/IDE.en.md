# Using each vendor's IDE and configurator

With no `compile_commands.json`, `gangmu scan --project` reads the IDE project for **the files the build actually compiles** (files the configuration leaves out do not count), so only the components that go into the firmware are reported. The SDK releases vendors' configurators record (CubeMX, SysConfig, FSP, Smart Configurator...) are read during every scan; they need no option.

```bash
# the project file, or the directory that holds it
gangmu scan <tree root> --project <project file or directory> [--configuration <configuration/target>]
```

- Without `--configuration`, the first (default) configuration or target is used; a note lists the others.
- When a project links an SDK from outside its directory, the scan root must include it, or a note says "listed source files do not exist on disk".
- With a GCC-style toolchain, `gangmu wrap -o compile_commands.json -- make` observes a real build and is the most exact.

## IDEs of Chinese vendors

| IDE | Vendor / chips | Pass to `--project` | Read |
|---|---|---|---|
| MounRiver Studio | WCH (CH32V, CH32F, CH5xx) | `.wvproj` or the project directory | the Eclipse project's sources, linked folders, files excluded per configuration |
| CDK (剑池) | T-Head XuanTie RISC-V, Allwinner | `.cdkproj` or the project directory | every listed file |
| RT-Thread Studio | RT-Thread BSPs | the project directory (`.project`/`.cproject`) | as Eclipse; RT-Thread packages are read from `.config` and `packages/pkgs.json` |
| GD32 Embedded Builder, AT32 IDE, Nuclei Studio and other Eclipse-based IDEs | GigaDevice, Artery, Nuclei | the project directory | as Eclipse |

The vendors' peripheral libraries are identified from their device headers' version macros with no option: WCH CH32, Nations N32, Geehy APM32, Artery AT32, XHSC (HDSC) HC32, GigaDevice GD32.

## IDEs of international vendors (widely used in China too)

| IDE | Pass to `--project` | Read |
|---|---|---|
| Keil MDK (C51 too) | `.uvprojx` / `.uvproj`, multi-project workspace `.uvmpw` | each target's files; file and group "Include in Build"; RTE software components (from CMSIS packs, with versions) |
| IAR Embedded Workbench | `.ewp`, workspace `.eww` | each configuration's files; file and group exclusions |
| STM32CubeIDE, NXP MCUXpresso IDE, TI CCS, Renesas e2 studio, Infineon DAVE, Arm DS and other Eclipse CDT IDEs | the project directory (`.project`/`.cproject`) | source folders, linked folders (path variables too), files and folders excluded per configuration |
| SEGGER Embedded Studio | `.emProject` | listed files, files added by dynamic folders and filters, files and folders excluded per configuration |
| Microchip MPLAB X | the `*.X` directory or `nbproject/configurations.xml` | each configuration's files and exclusions |
| Microchip Studio / Atmel Studio | `.cproj` | the compiled files |
| Renesas CS+ | `.mtpj` | the files the current build mode builds |
| CMake projects: ESP-IDF, Zephyr, nRF Connect SDK, CLion, VS Code | not `--project`: `--compile-db build/compile_commands.json` | every compilation unit in the database |

## SDK releases configurators record (read automatically)

| Tool | File | Components reported |
|---|---|---|
| STM32CubeMX | `*.ioc` | the STM32Cube firmware package (STM32CubeF4 1.27.1); middleware enabled but not generated (FreeRTOS, FatFs, LwIP, Mbed TLS, USB libraries, the ThreadX family) |
| TI SysConfig | `*.syscfg` | the SDK it was generated for (SimpleLink CC13xx/CC26xx SDK 6.40.00.13, MSPM0 SDK) |
| Silicon Labs Simplicity Studio | `*.slcp` | the Simplicity SDK / Gecko SDK release |
| Infineon ModusToolbox | `deps/*.mtb`, `libs/*.mtb` | every library and the tag it is pinned to (a vendor branch tag is reported as written, not as an upstream release) |
| NXP MCUXpresso SDK | `*manifest*.xml` | the MCUXpresso SDK release |
| Renesas FSP (RA) | `configuration.xml`, `ra/fsp/inc/fsp_version.h` | FSP and the third-party components selected (pack versions, marked when they are not the upstream release) |
| Renesas Smart Configurator (RX, RL78) | `*.scfg` | each FIT module and its release; `r_emwin_rx` as SEGGER emWin |
| Microchip Studio | `<AsfVersion>` in `.cproj` | the Atmel Software Framework release |
| STM32Cube / CMSIS-Pack | `Release_Notes.html`, `*.pdsc` | ST HAL, CMSIS device files, CMSIS pack releases |

A component a configurator declares is reported from the declaration while its sources are not in the tree ("sources are not generated in this tree"); once they are, the release the rules read from the code wins and the declaration is attached as evidence. With `--project`, only the built project's declarations count.

## Automotive, aerospace and industrial toolchains

| Industry | IDE / tool | Use | Read |
|---|---|---|---|
| Automotive, medical, aerospace | Green Hills MULTI | `--project app.gpj` (the top-level workspace or one project) | every sub-project (`[Program]`, `[Library]`) in turn, files located by `:sourceDir=`; the compiler's own files (an undefined macro such as `$__TOOLS_PATH`) do not count |
| Automotive (Infineon AURIX) | AURIX Development Studio, TASKING (Eclipse) | `--project <project directory>` | as Eclipse |
| Automotive (AUTOSAR) | any vendor's basic software (Vector MICROSAR, EB tresos, ETAS, MCAL...) | automatic | each `BSW-IMPLEMENTATION` in `*.arxml`: module, software version, vendor id, AUTOSAR release; each module release once, preferring the place its sources are |
| Automotive (AUTOSAR) | EB tresos | automatic | each module plugin's `plugin.xml`: software version, AUTOSAR release, layer (MCAL...), vendor |
| Automotive (AUTOSAR) | Vector DaVinci | automatic | the MICROSAR delivery (SIP) in `*.dpa` |
| Aerospace, industrial | Wind River Workbench (VxWorks) | `--project <project directory>` (Eclipse) | also the VxWorks release from `.wrproject`, with NVD's CPE |
| Industrial, aerospace (China) | ACOINFO RealEvo-IDE (SylixOS) | `--project <project directory>` (Eclipse) | the kernel source in a SylixOS base project, at the release `k_kernel.h` states |
| FPGA SoC, ADI DSP | AMD/Xilinx Vitis, ADI CrossCore Embedded Studio (Eclipse) | `--project <project directory>` | as Eclipse |

## Examples

```bash
# WCH CH32V307, MounRiver Studio
gangmu scan ~/ch32v307 --project ~/ch32v307/EVT/EXAM/ETH/DNS/DNS.wvproj

# Renesas RX, an e2 studio project linking its sources from elsewhere through path variables
gangmu scan ~/rx72n-envision-kit --project ~/rx72n-envision-kit/projects/renesas/rx72n_envision_kit/e2studio/aws_demos

# Keil multi-project workspace (bootloader + application)
gangmu scan ~/fw --project ~/fw/MDK-ARM/product.uvmpw

# IAR, the Release configuration
gangmu scan ~/fw --project ~/fw/EWARM/app.ewp --configuration Release

# Microchip MPLAB X
gangmu scan ~/fw --project ~/fw/app.X

# Green Hills MULTI, from the top-level workspace
gangmu scan ~/ecu --project ~/ecu/build/ecu_workspace.gpj
```
