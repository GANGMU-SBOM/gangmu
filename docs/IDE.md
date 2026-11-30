# 各家 IDE 与配置工具的用法

没有 `compile_commands.json` 时，`gangmu scan` 可以用 `--project` 读 IDE 工程，得到**实际参与编译的文件**（按当前配置排除的文件不算），从而只报告真正编进固件的组件。厂商配置工具（CubeMX、SysConfig、FSP、Smart Configurator 等）记录的 SDK 版本不需要任何参数，扫描时自动读取。

```bash
# 指向工程文件，或工程所在目录（会自动找工程文件）
gangmu scan <源码树根目录> --project <工程文件或目录> [--configuration <配置/目标名>]
```

- `--configuration` 不给时用第一个（默认）配置或目标，工程有多个时会在备注里列出。
- 工程链接了树外的 SDK 时，扫描根目录要包含那些目录，否则备注会提示“listed source files do not exist on disk”。
- 有 GCC 类工具链时也可以用 `gangmu wrap -o compile_commands.json -- make` 旁观一次真实构建，结果最准。

## 国内厂商的 IDE

| IDE | 厂商 / 常见芯片 | 传给 `--project` | 读出什么 |
|---|---|---|---|
| MounRiver Studio | 沁恒 WCH（CH32V、CH32F、CH5xx） | `.wvproj` 或工程目录 | Eclipse 工程的源文件、链接目录、按配置排除的文件 |
| 剑池 CDK | 平头哥玄铁 RISC-V、全志等 | `.cdkproj` 或工程目录 | 列出的每个文件 |
| RT-Thread Studio | RT-Thread 各 BSP | 工程目录（`.project`/`.cproject`） | 同 Eclipse；RT-Thread 软件包另由 `.config`、`packages/pkgs.json` 声明读出 |
| GD32 Embedded Builder、AT32 IDE、Nuclei Studio 等 Eclipse 系 | 兆易、雅特力、芯来等 | 工程目录 | 同 Eclipse |

国内厂商的外设库会按器件头文件里的版本宏自动识别，不需要参数：沁恒 CH32、国民技术 N32、极海 APM32、雅特力 AT32、小华（华大）HC32、兆易 GD32。

## 国外厂商的 IDE（国内也广泛使用）

| IDE | 传给 `--project` | 读出什么 |
|---|---|---|
| Keil MDK（含 C51） | `.uvprojx` / `.uvproj`，多工程工作区 `.uvmpw` | 每个目标的文件；文件级和组级的“Include in Build”；RTE 软件组件（来自 CMSIS 包，带版本） |
| IAR Embedded Workbench | `.ewp`，工作区 `.eww` | 每个配置的文件；文件级和组级的排除 |
| STM32CubeIDE、NXP MCUXpresso IDE、TI CCS、瑞萨 e2 studio、Infineon DAVE、Arm DS 等 Eclipse CDT 系 | 工程目录（`.project`/`.cproject`） | 源目录、链接目录（含路径变量）、按配置排除的文件和目录 |
| SEGGER Embedded Studio | `.emProject` | 列出的文件、按目录和过滤条件动态加入的文件、按配置排除的文件和目录 |
| Microchip MPLAB X | `*.X` 目录或 `nbproject/configurations.xml` | 每个配置的文件和排除项 |
| Microchip Studio / Atmel Studio | `.cproj` | 参与编译的文件 |
| 瑞萨 CS+ | `.mtpj` | 当前构建模式下参与构建的文件 |
| ESP-IDF、Zephyr、nRF Connect SDK、CLion、VS Code 等 CMake 工程 | 不用 `--project`，用 `--compile-db build/compile_commands.json` | 编译数据库里的每个编译单元 |

## 配置工具记录的 SDK 版本（自动读取）

| 工具 | 文件 | 报告的组件 |
|---|---|---|
| STM32CubeMX | `*.ioc` | STM32Cube 固件包（如 STM32CubeF4 1.27.1）；启用了但未生成源码的中间件（FreeRTOS、FatFs、LwIP、Mbed TLS、USB 库、ThreadX 系列） |
| TI SysConfig | `*.syscfg` | 生成它的 SDK（如 SimpleLink CC13xx/CC26xx SDK 6.40.00.13、MSPM0 SDK） |
| Silicon Labs Simplicity Studio | `*.slcp` | Simplicity SDK / Gecko SDK 版本 |
| Infineon ModusToolbox | `deps/*.mtb`、`libs/*.mtb` | 每个依赖库及其锁定的标签（厂商分支标签按原样报告，不当作上游版本） |
| NXP MCUXpresso SDK | `*manifest*.xml` | MCUXpresso SDK 版本 |
| 瑞萨 FSP（RA） | `configuration.xml`、`ra/fsp/inc/fsp_version.h` | FSP 版本和所选第三方组件（包版本不一定等于上游版本，会注明） |
| 瑞萨 Smart Configurator（RX、RL78） | `*.scfg` | 每个 FIT 模块及版本；`r_emwin_rx` 报告为 SEGGER emWin |
| Microchip Studio | `.cproj` 的 `<AsfVersion>` | Atmel Software Framework 版本 |
| STM32Cube / CMSIS-Pack | `Release_Notes.html`、`*.pdsc` | ST HAL、CMSIS 设备文件、CMSIS 包版本 |

配置工具声明的组件，源码不在树里时只按声明报告（标明“sources are not generated in this tree”）；源码在树里时，以规则从代码里识别出的版本为准，声明作为证据附上。用 `--project` 时，只报告这次构建所属工程的声明。

## 示例

```bash
# 沁恒 CH32V307，MounRiver Studio
gangmu scan ~/ch32v307 --project ~/ch32v307/EVT/EXAM/ETH/DNS/DNS.wvproj

# 瑞萨 RX，e2 studio 工程（源码通过路径变量链接到仓库别处）
gangmu scan ~/rx72n-envision-kit --project ~/rx72n-envision-kit/projects/renesas/rx72n_envision_kit/e2studio/aws_demos

# Keil 多工程工作区（引导程序 + 应用）
gangmu scan ~/fw --project ~/fw/MDK-ARM/product.uvmpw

# IAR，指定 Release 配置
gangmu scan ~/fw --project ~/fw/EWARM/app.ewp --configuration Release

# Microchip MPLAB X
gangmu scan ~/fw --project ~/fw/app.X
```
