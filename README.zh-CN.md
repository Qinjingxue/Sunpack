<p align="center">
  <img src="sunpack.png" width="96" alt="SunPack">
</p>
<h1 align="center">SunPack</h1>
<p align="center"><b>面向 Windows 的全自动化压缩包处理工具，后台自动处理压缩包，无需手动解压</b><br></p>

<p align="center"><b>简体中文</b> · <a href="README.md">English</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="https://github.com/Qinjingxue/Sunpack/releases/latest">下载</a></p>

<p align="center">
  <a href="https://github.com/Qinjingxue/Sunpack/releases/latest"><img src="https://img.shields.io/github/v/release/Qinjingxue/Sunpack?label=%E6%9C%80%E6%96%B0%E7%89%88%E6%9C%AC" alt="最新版本"></a>
  <img src="https://img.shields.io/badge/平台-Windows%20%E4%B8%93%E7%94%A8-2f6070" alt="Windows 专用">
  <a href="docs/zh-CN/licensing.md"><img src="https://img.shields.io/badge/license-MIT%20%2B%20third--party-blue" alt="许可证"></a>
</p>

<p align="center">
  <img src="sunpack_zh.gif" width="80%" alt="SunPack demo">
</p>

---

## 内容导航

- [安装说明](#安装说明)
- [使用指南](#使用指南)
  - [命令速览](#命令速览)
  - [密码管理](#密码管理)
  - [GUI管理面板](#gui管理面板)
  - [使用注意](#使用注意)
- [核心能力](#核心能力)
  - [递归处理](#递归处理)
  - [后处理](#后处理)
  - [Watch模式监控系统](#watch模式监控系统)
  - [稳健性和wal崩溃恢复](#稳健性和wal崩溃恢复)
  - [高并发和速度优化](#高并发和速度优化)
  - [后台低资源占用](#后台低资源占用)
- [配置](#配置)
- [开发与测试](#开发与测试)
  - [开发相关](#开发相关)
  - [架构速览](#架构速览)
  - [测试](#测试)
  - [可复现的 worker 与 7-Zip 对比测试](#可复现的-worker-与-7-zip-对比测试)
- [已知问题](#已知问题)
- [参与贡献](#参与贡献)
- [致谢](#致谢)
- [许可证](#许可证)
- [联系方式](#联系方式)

## 安装说明

### 系统要求

SunPack 支持 Windows 10 版本 1709 及更高版本和 Windows 11。支持的文件系统为 NTFS 和具备目录扩展属性（EA）的 ReFS。实测 Windows 11 内部版本 26200 的 ReFS 3.14 支持此功能，Windows 10 企业版 LTSC 2021 的 ReFS 3.4 缺少此功能。可运行 `fsutil fsinfo volumeinfo X:` 查看卷是否支持扩展属性。

从 [GitHub Releases](https://github.com/Qinjingxue/Sunpack/releases/latest) 下载最新的 `sunpack-windows-<arch>-<version>-setup.exe`

1. 根据系统架构选择安装包：Intel/AMD 64 位 Windows 选择 `x64`，Windows on ARM 选择 `arm64`。
2. 运行安装器并接受 UAC 提权。默认安装到 `C:\Program Files\SunPack`；安装 Watch Broker 服务需要管理员权限。
3. 按需选择安装向导中的附加项：
   - 将安装目录加入本机 `PATH`。完成安装后请重新打开 PowerShell。
   - 注册资源管理器中的文件夹、文件夹背景右键菜单。
   - 随 Windows 启动 SunPack Watch（默认不启用）。

也可以通过 WinGet 安装：

```powershell
winget install sunpack
```

---

## 使用指南

### 命令速览

| 命令        | 简写  | 说明                                         |
| ----------- | ----- | -------------------------------------------- |
| `extract`   | `e`   | 解压文件                                     |
| `watch`     | `w`   | 监控目录，发现压缩文件后自动解压             |
| `scan`      | `s`   | 只读扫描压缩包并确认密码         |
| `passwords` | `pw`  | 查看本次会参与尝试的密码列表。               |
| `config`    | `cfg` | 查看或校验当前有效配置                       |
| `daemon`    | `d`   | 启停后台进程及管理登录启动项                 |
| `doctor`    | `doc`   | 非破坏性检查安装状态和运行环境               |
| `version`   | `ver` | 输出当前安装的 SunPack 版本号                |

> 详细参数见 [CLI 参数说明](docs/zh-CN/cli_parameters.md)。

### 密码管理

在[GUI管理面板](#gui管理面板)的“密码管理”页中，可按目录编辑密码，或将剪贴板历史保存为候选密码。

Sunpack为达到最大方便性，在使用时会尝试从各处获取密码，高速尝试所有候选密码，在上千候选密码下几乎无感速度，自动找到正确密码并使用，使用的密码来源有：

- JSON 密码文件：安装版位于 `%ProgramData%\SunPack\builtin_passwords.json`，可在管理面板的“密码管理”页面编辑。`passwords` 中的记录使用 `value` 保存密码，可用 `scopes` 指定多个绝对目录；省略即全局生效。Watch 自动维护独立的 `clipboard_history`，默认最多 30 条。密码列表用布尔字段 `enabled` 控制是否作为候选密码。
- 用户输入：右键菜单，CLI调出的交互输入密码模式的输入
- 剪贴板：解压前自动读取剪贴板文本作为密码

验证密码和分卷候选期间，解压进度会暂时显示为 0%；候选较多或验证成本较高时可能持续较久，可以通过进度通知取消任务。

### GUI管理面板

从 Watch 托盘或开始菜单搜索Sunpackgui，打开管理面板，任务、监控目录、密码与配置集中管理。

- **程序小巧**：GUI 本体约 4 MB，内存占用低。
- **无需额外运行时**：纯C++ 仿Windows 界面，不依赖浏览器内核、.NET 等外部运行时。
- **启动快、操作流畅**：打开和交互响应迅速，任务、目录、密码与配置一屏管理。
- **用完即退出**：关闭窗口后 GUI 完全退出，不在后台常驻。

![SunPack 配置](docs/images/gui.zh-CN.png)

### 使用注意

- 深度检测参数：程序在正常模式已经能够检测几乎所有伪装文件，深度检测参数请仅在程序遇到某些强伪装的文件，正常无法识别时开启，日常开启会导致误解压大量正常文件。

---

## 核心能力

### 识别能力

- 通过文件二进制数据识别潜在的压缩文件，支持伪装扩展名、载体和分卷。支持 ZIP、ZIPX、RAR3/4/5、7z（含 7z-Zstandard 与 7z-LZ4）、Zstandard、gzip、bzip2、TAR、XZ、LZ4 和独立 ENC v4 文件。ZIPX 不支持 WinZip 专用 JPEG、MP3、WavPack 算法，LZ4 不支持 legacy 和 dictionary。

### 递归处理

- 默认递归寻找嵌套压缩包，即在解压成功后的文件夹下寻找是否有明显的需要进一步解压的压缩包并进行递归处理，该算法经过优化，大部分情况下不会误解压不应进一步解压的文件

### 后处理

- 自动在解压成功后压平无意义嵌套单子目录，只保留顶层文件夹，并将原压缩文件移入回收站或者直接删除（配置："archive_cleanup_mode": "r"调整，默认移入回收站），如果处理出错会自动清理错误输出并报错
- 如果监控的文件夹内，下载的文件是需要进行BT做种的，请手动调整"archive_cleanup_mode": "r"至"k"，不然源文件可能存在竞态被迅速删除

### Watch模式监控系统

- watch监控系统基于精心设计的识别算法，监控并处理压缩文件，能够迅速监控并识别对应目录新增的压缩文件，不处理非压缩文件
- 能够识别缺失分卷或密码的场景，并在密码来源或者分卷变化后自动重试。进行处理时使用windows通知来显示进度
- 每个监控目录可以配置独立的输出根目录，具体命令和持久化格式见 [CLI 参数说明](docs/zh-CN/cli_parameters.md)。

### 稳健性和WAL崩溃恢复

- 在磁盘空间不足时自动暂停解压任务，并能够自动在磁盘空间充足后继续解压，无需手动重试
- 拥有文件验证系统，允许部分损坏文件解压出部分可用文件，而不是一次性失败，完全失败时也能自动清理损坏文件，不会残留需手动清理的遗留文件
- 采用类似数据库的WAL思想，解压处理过程中意外断电或进程崩溃不会留下半成品或损坏状态，程序能正确处理并在恢复后完成任务
- 测试体系覆盖多种复杂归档、并发与崩溃恢复场景，用于持续验证处理正确性。

### 高并发和速度优化

- 一次性可并发处理大量归档文件，且有一套并发算法来合理分配并发，在多文件解压场景下无需手动单独解压，将文件放入一个目录内即可自动迅速完成解压
- 高性能计算和IO部分使用Rust和C++原生代码处理，且使用overlapped IO，重叠7z解压时的读取，计算和输出部分，拥有较好的资源利用能力
- 7z后端解码器上，使用zlib-ng优化了7z的Deflate解码速度，使用并发计算优化了rar和bz2的解码速度
- 针对各种场景有丰富benchmark用例，针对benchmark优化接近可维护性上限

### 后台低资源占用

- 缓存生命周期管理完善，自动在处理文件后释放无用缓存
- 系统空闲时完全事件通知，后台空闲无轮询检测占用CPU

---

## 配置

主配置文件是 `sunpack_config.json`，`sunpack_advanced_config.json` 提供其余默认值。Watch 会自动重新加载配置变更。

普通配置的同名值优先于高级配置。升级时只保证保留当前普通设置，不保留手动复制到普通配置中的纯高级字段。

配置校验命令：

```powershell
sunpack config validate
```

常用设置和示例见 [配置指南](docs/zh-CN/configuration.md)。

---

## 开发与测试

### 开发相关

运行开发脚本前，请准备以下环境。

- Windows 10/11 x64 或 Windows 11 ARM64，使用 PowerShell 5.1 或更新版本。
- Git for Windows、uv 0.12 或更新版本、rustup，以及 rustup 管理的 Rust MSVC 工具链。确保 `git`、`uv`、`rustup`、`cargo` 在 PATH 中。
- Visual Studio Build Tools 2022 或 Visual Studio 2022，安装 **使用 C++ 的桌面开发** 工作负载、MSVC 工具集及 Windows SDK。构建 ARM64 时还需要 MSVC ARM64 构建工具和 **C++ Clang tools for Windows**（`clang-cl`）。
- 首次准备 Python、Cargo 依赖和测试工具需要联网。脚本通过 uv 准备 Python、`.venv` 和 CMake，并通过 rustup 补齐所选架构的 Rust target。

```powershell
.\scripts\setup_windows_dev.ps1
```

在 Windows 11 ARM64 上使用 `-Arch arm64` 准备原生开发和验收环境。在 x64 上交叉构建 ARM64 时使用 `-Arch arm64 -SkipAcceptanceTestTools`。

生成 Windows 安装包前，另外安装 Inno Setup 6。

```powershell
.\scripts\build_windows.ps1
```

脚本选项、测试和发布流程见 [开发文档](docs/zh-CN/development_setup.md)。
开发边界见文档 [文档](docs/zh-CN/development_boundaries.md)
使用AI开发者务必使AI阅读仓库内的AGENTS.md进行开发，并遵守开发规范

### 架构速览

```text
CLI / Watch / 资源管理器（runtime）
  -> 流程协调器（pipeline）
     -> 文件系统扫描与分流
        +-- Relations：RAR / 7z / ZIP，含分卷
        +-- Detection：TAR 和压缩流
        +-- Embedded：处理未识别文件中的嵌入归档
     -> 递归授权 -> 密码处理 -> 解压
     -> 执行结果收尾 -> 后处理
```

Rust 负责底层扫描和归档分析；C++ worker 集成 7-Zip 源码执行解压。

### 测试

安装测试依赖并运行默认测试：

```powershell
uv sync --locked --extra test
uv run --locked pytest
```

验收测试：

```powershell
.\run_acceptance_tests.ps1
```

### 可复现的 worker 与 7-Zip 对比测试

2027-01-01，**SunPack v1.5.11** x64 原生 worker（`279992fd`）在 18 项中的 **15 项**耗时中位数低于 **7-Zip 26.07**。逐项中位数之和分别为 9,731.33 ms 和 12,468.61 ms，worker 少用 22.0%。该合计只汇总本组样本，不能代表并发批次的完成时间。

每项使用两个 150 MiB 文件，共 300 MiB。每项交替测量 11 组，无预热。双方均计入文件写回和目录同步。每项复用一个 worker，`7z.exe` 每次新启动，计入启动和退出后补做的同步。表中耗时与采样峰值 RSS 均取中位数，比值均为 worker 除以 7-Zip。

[测试方法与复现步骤](docs/zh-CN/benchmark_worker_vs_7z_300m.md) · [198 组逐次数据（CSV）](docs/worker-vs-7z-300m-v1.5.11.csv)

| 格式 | Worker 耗时 (ms) | 7-Zip 耗时 (ms) | 耗时比 | Worker 峰值 RSS (MiB) | 7-Zip 峰值 RSS (MiB) | RSS 比 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 7z 分卷 | 493.83 | 348.36 | 1.418 | 254.04 | 458.45 | 0.554 |
| 7z 非固实 | 210.21 | 408.75 | 0.514 | 82.50 | 308.13 | 0.268 |
| 7z 固实 | 493.32 | 321.89 | 1.533 | 257.24 | 458.41 | 0.561 |
| BZip2 | 2,526.31 | 2,861.23 | 0.883 | 64.19 | 12.73 | 5.041 |
| Gzip | 147.46 | 355.79 | 0.414 | 16.59 | 8.30 | 1.998 |
| RAR5 分卷 | 464.17 | 865.45 | 0.536 | 85.23 | 40.59 | 2.100 |
| RAR4 非固实 | 250.51 | 338.28 | 0.741 | 25.35 | 11.59 | 2.187 |
| RAR4 固实 | 2,732.70 | 723.49 | 3.777 | 22.08 | 12.34 | 1.789 |
| RAR5 非固实 | 174.23 | 314.51 | 0.554 | 51.68 | 39.70 | 1.302 |
| RAR5 固实 | 448.11 | 831.19 | 0.539 | 51.79 | 40.57 | 1.277 |
| TAR | 153.50 | 287.16 | 0.535 | 20.05 | 7.39 | 2.712 |
| TBZ2 | 699.14 | 2,889.51 | 0.242 | 64.29 | 12.73 | 5.052 |
| TGZ | 141.13 | 345.81 | 0.408 | 16.62 | 8.30 | 2.001 |
| TXZ | 216.53 | 326.83 | 0.663 | 384.16 | 458.61 | 0.838 |
| TZST | 105.39 | 301.95 | 0.349 | 18.52 | 9.89 | 1.872 |
| XZ | 215.80 | 288.87 | 0.747 | 384.17 | 458.61 | 0.838 |
| ZIP | 152.63 | 354.09 | 0.431 | 19.01 | 8.09 | 2.351 |
| ZST | 106.37 | 305.44 | 0.348 | 18.56 | 9.89 | 1.877 |

---

## 已知问题

- 部分压缩文件因信息限制，无法低成本快速尝试密码。密码候选较多时，解压进度可能长时间停留在 0，且程序无响应；请手动停止解压并减少密码候选。

## 参与贡献

欢迎通过 [GitHub Issues](https://github.com/Qinjingxue/Sunpack/issues) 报告问题、提出建议，也欢迎提交 [Pull Request](https://github.com/Qinjingxue/Sunpack/pulls) 改进项目。

报告问题时可附上相关日志。安装版默认位置：

- Watch 事件：`%ProgramData%\SunPack\.sunpack_watch\events.json` 和 `events.json.store`
- 解压失败报告：`%ProgramData%\SunPack\.sunpack_watch\failures\failed-*.txt`
- 后台 Runtime：`%ProgramData%\SunPack\runtime-*.state.events.json` 及对应 `.store` 目录

显示历史清单与对应 `.store` 数据目录需一起打包，不是可逐行读取的 JSONL。状态目录固定为数据目录下的 `.sunpack_watch`。提交前请删除日志中的密码、私人路径等敏感信息。

## 致谢

感谢所有为 SunPack 提交代码、报告问题和提供建议的贡献者与用户。SunPack 也受益于众多开源项目，特别感谢 [Core UI](https://github.com/ghboke/core-ui)（SunPack 的原生 UI 技术栈）、[7-Zip](https://www.7-zip.org/)、[zlib-ng](https://github.com/zlib-ng/zlib-ng)、[LZ4](https://github.com/lz4/lz4) 和 [RustCrypto](https://github.com/RustCrypto) 项目及其维护者。相关第三方组件和许可证信息见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

## 许可证

SunPack 独立编写的代码采用 [MIT 许可证](LICENSE)，包括 Worker 的原创应用代码。Worker 内置修改过的 7-Zip，Runtime 内置 7-Zip 的 Deflate64 解码器。适用的 7-Zip 代码及其使用受 GNU LGPL 2.1 或更高版本约束。第三方代码及对它的修改按适用的上游条款分发。

仓库包含多个第三方组件，包括位于 `sunpack/sevenzip_bridge/7z2604-src/` 的 7-Zip 26.07 裁剪定制实现（沿用原目录名）、位于 `sunpack/sevenzip_bridge/zlib-ng-2.3.3/` 的 zlib-ng 2.3.3、位于 `sunpack/third_party/lz4/` 的 LZ4 1.10.0，以及改编自 RustCrypto 的加密算法实现。这些组件仍受各自原始许可证约束。各组件的范围、版权与许可证信息，以及发布时需要附带的许可材料，详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)、[licenses/](licenses/) 和 [许可与分发说明](docs/zh-CN/licensing.md)。

其中，7-Zip 源码许可证副本位于 [licenses/7zip-source-license.txt](licenses/7zip-source-license.txt)，GNU LGPL 2.1 完整文本位于 [licenses/LGPL-2.1.txt](licenses/LGPL-2.1.txt)；其他组件的许可证副本见 [licenses/](licenses/)。

## 联系方式

作者邮箱：[2940293874wang@gmail.com](mailto:2940293874wang@gmail.com)
