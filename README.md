<p align="center">
  <img src="sunpack.png" width="96" alt="SunPack">
</p>
<h1 align="center">SunPack</h1>
<p align="center"><b>A fully automated archive processing tool for Windows that handles compressed files in the background—no manual extraction required.</b><br></p>

<p align="center"><a href="README.zh-CN.md">简体中文</a> · <b>English</b> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="https://github.com/Qinjingxue/Sunpack/releases/latest">Downloads</a></p>

<p align="center">
  <a href="https://github.com/Qinjingxue/Sunpack/releases/latest"><img src="https://img.shields.io/github/v/release/Qinjingxue/Sunpack?label=Latest%20release" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/platform-Windows%20only-2f6070" alt="Windows only">
  <a href="docs/licensing.md"><img src="https://img.shields.io/badge/license-MIT%20%2B%20third--party-blue" alt="Licensing"></a>
</p>

<p align="center">
  <img src="sunpack_en.gif" width="80%" alt="SunPack demo">
</p>

---

## Contents

- [Installation](#installation)
- [Usage guide](#usage-guide)
  - [Command overview](#command-overview)
  - [Password management](#password-management)
  - [GUI manager](#gui-manager)
  - [Usage note](#usage-note)
- [Core capabilities](#core-capabilities)
  - [Recursive processing](#recursive-processing)
  - [Post-processing](#post-processing)
  - [Watch mode monitoring system](#watch-mode-monitoring-system)
  - [Robustness and WAL crash recovery](#robustness-and-wal-crash-recovery)
  - [High concurrency and speed optimization](#high-concurrency-and-speed-optimization)
  - [Low background resource usage](#low-background-resource-usage)
- [Configuration](#configuration)
- [Development and testing](#development-and-testing)
  - [Development](#development)
  - [Architecture at a glance](#architecture-at-a-glance)
  - [Testing](#testing)
  - [Reproducible worker vs. 7-Zip benchmark](#reproducible-worker-vs-7-zip-benchmark)
- [Known Issue](#Known-Issue)
- [Contributing](#contributing)
- [Acknowledgements](#acknowledgements)
- [License](#license)
- [Contact](#contact)

## Installation

### System requirements

SunPack supports Windows 10 version 1709 or later and Windows 11. Supported file systems are NTFS and ReFS volumes with directory extended attributes (EAs). ReFS 3.14 on Windows 11 build 26200 passed testing. ReFS 3.4 on Windows 10 Enterprise LTSC 2021 lacks the required EAs. To check a volume, run `fsutil fsinfo volumeinfo X:` and look for extended attribute support.

Download the latest `sunpack-windows-<arch>-<version>-setup.exe` from [GitHub Releases](https://github.com/Qinjingxue/Sunpack/releases/latest).

1. Pick the installer that matches your system architecture: `x64` for Intel/AMD 64-bit Windows, `arm64` for Windows on ARM.
2. Run the installer and accept the UAC elevation prompt. It installs to `C:\Program Files\SunPack` by default; installing the Watch Broker service requires administrator privileges.
3. Choose the optional items in the setup wizard as needed:
   - Add the installation directory to the machine `PATH`. Reopen PowerShell after the installation completes.
   - Register the Explorer context menu for folders and folder backgrounds.
   - Start SunPack Watch with Windows (disabled by default).

To install with WinGet, run:

```powershell
winget install sunpack
```

---

## Usage guide

### Command overview

| Command     | Short form | Description                                                          |
| ----------- | ---------- | -------------------------------------------------------------------- |
| `extract`   | `e`        | Extract files.                                                       |
| `watch`     | `w`        | Monitor directories and extract archives automatically once found.   |
| `scan`      | `s`        | Scan a directory for archives; useful for identifying archives.      |
| `passwords` | `pw`       | Show the password list that will be attempted in this run.           |
| `config`    | `cfg`      | Show or validate the effective configuration.                        |
| `doctor`    | `d`        | Non-destructive check of installation and runtime health.            |
| `version`   | `ver`      | Print the installed SunPack version.                                 |

> See [CLI parameter reference](docs/cli_parameters.md) for detailed options.

### Password management

Use the [manager](#gui-manager) to edit passwords by folder or save clipboard history entries as password candidates.

For maximum convenience, SunPack gathers passwords from several sources at run time, tries all candidate passwords at high speed — with thousands of candidates it is nearly imperceptible — and automatically finds and uses the correct one. The password sources are:

- JSON password file: the installed version uses `%ProgramData%\SunPack\builtin_passwords.json`, editable on the manager's Passwords page. Records in `passwords` contain `value` and optional `scopes` listing absolute directories; omit `scopes` for global use. Watch maintains a separate `clipboard_history`, limited to 30 entries by default. Each saved password requires a boolean `enabled` field.
- User input: the context menu, and the interactive password prompt launched from the CLI.
- Clipboard: the clipboard text is read as a password before extraction.

Progress stays at 0% while password and volume candidates are being verified. Large candidate lists or expensive checks can take longer; the progress notification can cancel the task.

### GUI manager

Open the manager from the Watch tray or by searching for Sunpackgui in the Start menu to manage tasks, monitored folders, passwords, and settings in one place.

- **Compact**: the GUI executable is about 4 MB and uses little memory.
- **No extra runtime**: a C++ Windows interface with no dependency on a browser engine, .NET, or similar external runtimes.
- **Fast and responsive**: opens quickly and keeps interactions snappy while managing tasks, folders, passwords, and settings.
- **Exits when closed**: the GUI does not stay resident in the background.

![SunPack settings](docs/images/gui.en.png)

### Usage note

- Deep detection: SunPack's normal mode can already detect almost all disguised files. Enable deep detection only when the program cannot recognize a particularly well-disguised file in normal mode. Leaving it enabled during everyday use may cause many regular files to be mistakenly extracted.

---

## Core capabilities

### Recognition Capability

- Identifies potential archive files by analyzing their binary data, including disguised archives embedded within carrier files and multi-volume archives. Currently supports ZIP, ZIPX, RAR3/4/5, 7z, Zstandard (Zstd), Gzip, TAR, TBZ2, XZ, LZ4, and ENC v4. ZIPX does not support WinZip-specific JPEG, MP3, or WavPack compression methods. LZ4 does not support legacy format or dictionaries.

### Recursive processing

- Recursively searches for nested archives by default: after a successful extraction it checks whether the resulting folder contains archives that clearly should be extracted further, and processes them recursively. The algorithm is tuned so that, in most cases, it does not wrongly extract files that should not be extracted further.

### Post-processing

- Automatically flattens meaningless nested single-child directories after a successful extraction, keeping only the top-level folder, and moves the original archive to the Recycle Bin or deletes it (controlled by the `"archive_cleanup_mode": "r"` setting; the Recycle Bin is the default). If processing fails, it automatically cleans up the failed output and reports an error.
- If files downloaded to a monitored folder need to remain available for BitTorrent seeding, please manually change "archive_cleanup_mode": "r" to "archive_cleanup_mode": "k". Otherwise, the source files may be deleted too quickly due to a race condition.

### Watch mode monitoring system

- The watch system is built on a carefully designed identification algorithm that monitors and processes archives. It quickly detects and identifies newly added archives in the relevant directories and ignores non-archive files.
- It can recognize situations with missing volumes or passwords, and automatically retries after the password sources or the volumes change. It uses Windows notifications to show progress while processing.
- Each monitored directory can be configured with its own output root. See [CLI parameter reference](docs/cli_parameters.md) for the exact commands and the persistence format.

### Robustness and WAL crash recovery

- Automatically pauses extraction tasks when disk space runs out, and resumes them once enough disk space is available again — no manual retry needed.
- Uses the worker’s completed-file results to support optional partial recovery.
- Adopts a database-like WAL design: an unexpected power loss or process crash during extraction leaves no half-finished or corrupted state; the program handles it correctly and completes the task after recovery.
- The test suite covers a wide range of complex archive formats, concurrency scenarios, and crash recovery cases to continuously verify processing correctness.

### High concurrency and speed optimization

- Processes large numbers of archives concurrently, and has a concurrency algorithm that distributes work sensibly. In multi-file scenarios there is no need to extract files one by one — just drop them into a directory and they are all extracted quickly and automatically.
- Handles the high-performance computation and I/O paths in Rust and C++ native code, using overlapped I/O to overlap the read, compute, and output stages of 7z extraction. Resource utilization is good.

* For the 7-Zip backend decoders, zlib-ng was used to accelerate Deflate decompression, while parallel decoding was implemented to improve RAR and BZip2 decompression performance.

- Has a rich set of benchmark cases for various scenarios, and is optimized for those benchmarks close to the maintainability limit.

### Low background resource usage

- Manages cache lifetimes well and automatically releases useless caches after processing files.
- Uses purely event notifications while the system is idle; an idle background process consumes no CPU on polling.

---

## Configuration

The main configuration file is `sunpack_config.json`; `sunpack_advanced_config.json` supplies additional defaults. Watch automatically reloads configuration changes.

The main configuration automatically overrides the advanced configuration, and fields can be freely moved between the two.

Configuration validation command:

```powershell
sunpack config validate
```

See the [configuration guide](docs/configuration.md) for common settings and examples.

---

## Development and testing

### Development

Prepare the following before running the development setup script.

- Windows 10/11 x64 or Windows 11 ARM64, with PowerShell 5.1 or later.
- Git for Windows, uv 0.12 or later, and a Rust MSVC toolchain managed by rustup. Make `git`, `uv`, `rustup`, and `cargo` available on PATH.
- Visual Studio Build Tools 2022 or Visual Studio 2022 with the **Desktop development with C++** workload, MSVC tools, and a Windows SDK. ARM64 builds also require the MSVC ARM64 tools and **C++ Clang tools for Windows** (`clang-cl`).
- Network access for the first Python, Cargo dependency, and fixture tool setup. The script prepares Python, `.venv`, and CMake with uv and adds the selected Rust target with rustup.

```powershell
.\scripts\setup_windows_dev.ps1
```

Use `-Arch arm64` on Windows 11 ARM64 for native development and acceptance tests. Use `-Arch arm64 -SkipAcceptanceTestTools` to cross-build ARM64 on an x64 host.

Install Inno Setup 6 before building the Windows installer.

```powershell
.\scripts\build_windows.ps1
```

See the [development guide](docs/development_setup.md) for script options, testing, and release builds.
See [the documentation](docs/development_boundaries.md) for development boundaries.
Developers using AI must ensure that the AI reads the repository's AGENTS.md before making any changes and follows the development guidelines specified therein.

### Architecture at a glance

```text
CLI / Watch / Explorer (runtime)
  -> pipeline coordinator
     -> filesystem routing
        +-- Relations (RAR / 7z / ZIP, including volumes)
        +-- Detection (TAR and compression streams)
        +-- Embedded discovery (unresolved files)
     -> recursive authorization -> password handling -> extraction
     -> completion -> post-processing
```

Rust provides low-level scanning and archive analysis; the C++ worker extracts with the integrated 7-Zip source code.

### Testing

Install the test dependencies and run the default tests:

```powershell
uv sync --locked --extra test
uv run --locked pytest
```

Acceptance tests:

```powershell
.\run_acceptance_tests.ps1
```

### Reproducible worker vs. 7-Zip benchmark

On 2027-01-01, the **SunPack v1.5.11** x64 worker (`279992fd`) had a lower median time than **7-Zip 26.07** in **15 of 18 cases**. The case medians sum to 9,731.33 ms and 12,468.61 ms respectively, a 22.0% reduction for this workload. This sum does not measure concurrent batch time.

Each case used two 150 MiB files (300 MiB total). We measured 11 pairs per case, alternating the order without warmups. Timing includes file writeback and directory synchronization. The worker stayed running within each case. Each `7z.exe` run includes startup and the harness's post-exit sync. Times and sampled peak RSS are medians. Ratios divide the worker value by 7-Zip's.

[Method and reproduction](docs/benchmark_worker_vs_7z_300m.md) · [All 198 pairs (CSV)](docs/worker-vs-7z-300m-v1.5.11.csv)

| Format | Worker ms | 7-Zip ms | Time ratio | Worker RSS MiB | 7-Zip RSS MiB | RSS ratio |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 7z split | 493.83 | 348.36 | 1.418 | 254.04 | 458.45 | 0.554 |
| 7z non-solid | 210.21 | 408.75 | 0.514 | 82.50 | 308.13 | 0.268 |
| 7z solid | 493.32 | 321.89 | 1.533 | 257.24 | 458.41 | 0.561 |
| BZip2 | 2,526.31 | 2,861.23 | 0.883 | 64.19 | 12.73 | 5.041 |
| Gzip | 147.46 | 355.79 | 0.414 | 16.59 | 8.30 | 1.998 |
| RAR5 split | 464.17 | 865.45 | 0.536 | 85.23 | 40.59 | 2.100 |
| RAR4 non-solid | 250.51 | 338.28 | 0.741 | 25.35 | 11.59 | 2.187 |
| RAR4 solid | 2,732.70 | 723.49 | 3.777 | 22.08 | 12.34 | 1.789 |
| RAR5 non-solid | 174.23 | 314.51 | 0.554 | 51.68 | 39.70 | 1.302 |
| RAR5 solid | 448.11 | 831.19 | 0.539 | 51.79 | 40.57 | 1.277 |
| TAR | 153.50 | 287.16 | 0.535 | 20.05 | 7.39 | 2.712 |
| TBZ2 | 699.14 | 2,889.51 | 0.242 | 64.29 | 12.73 | 5.052 |
| TGZ | 141.13 | 345.81 | 0.408 | 16.62 | 8.30 | 2.001 |
| TXZ | 216.53 | 326.83 | 0.663 | 384.16 | 458.61 | 0.838 |
| TZST | 105.39 | 301.95 | 0.349 | 18.52 | 9.89 | 1.872 |
| XZ | 215.80 | 288.87 | 0.747 | 384.17 | 458.61 | 0.838 |
| ZIP | 152.63 | 354.09 | 0.431 | 19.01 | 8.09 | 2.351 |
| ZST | 106.37 | 305.44 | 0.348 | 18.56 | 9.89 | 1.877 |

---

## Known Issue

- For some archives, limited information prevents passwords from being tried quickly at low cost. With many password candidates, extraction may remain at 0% and appear unresponsive for a long time. Stop extraction manually and reduce the number of password candidates.

## Contributing

Contributions are welcome. Use [GitHub Issues](https://github.com/Qinjingxue/Sunpack/issues) to report bugs or suggest improvements, and submit a [Pull Request](https://github.com/Qinjingxue/Sunpack/pulls) to help improve the project.

When reporting a problem, you can attach relevant logs. Default locations for installed SunPack:

- Watch events: `%ProgramData%\SunPack\.sunpack_watch\events.json` and `events.json.store`
- Extraction failure reports: `%ProgramData%\SunPack\.sunpack_watch\failures\failed-*.txt`
- Background runtime: `%ProgramData%\SunPack\runtime-*.state.events.json` and matching `.store` directories

Include both the display manifest and its `.store` directory; display history is not a JSONL text log. State always lives in `.sunpack_watch` under the data directory. Remove passwords, private paths and other sensitive information before posting.

## Acknowledgements

Thank you to everyone who contributes code, reports issues, or shares suggestions for SunPack. The project also benefits from many open-source projects. Special thanks to the maintainers and contributors of [Core UI](https://github.com/ghboke/core-ui) (SunPack's native UI framework), [7-Zip](https://www.7-zip.org/), [zlib-ng](https://github.com/zlib-ng/zlib-ng), [LZ4](https://github.com/lz4/lz4), and [RustCrypto](https://github.com/RustCrypto). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for details about third-party components and their licenses.

## License

SunPack's independently written code, including original Worker application code, is licensed under [MIT](LICENSE). The Worker embeds modified 7-Zip code and the Runtime embeds 7-Zip's Deflate64 decoder. The LGPL-covered code and its use are subject to GNU LGPL 2.1 or later. Upstream terms continue to apply to third-party code and modifications to it.

The repository includes several third-party components, including a trimmed 7-Zip 26.07 source tree at `sunpack/sevenzip_bridge/7z2604-src/`, zlib-ng 2.3.3 at `sunpack/sevenzip_bridge/zlib-ng-2.3.3/`, LZ4 1.10.0 at `sunpack/third_party/lz4/`, and cryptographic algorithm implementations adapted from RustCrypto. These components remain subject to their respective original licenses. For component scope, copyright and license information, and the license materials required for releases, see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), [licenses/](licenses/), and [docs/licensing.md](docs/licensing.md).

The 7-Zip source license is copied at [licenses/7zip-source-license.txt](licenses/7zip-source-license.txt), and the full GNU LGPL 2.1 text is available at [licenses/LGPL-2.1.txt](licenses/LGPL-2.1.txt). License copies for other components are in [licenses/](licenses/).

## Contact

Author email: [2940293874wang@gmail.com](mailto:2940293874wang@gmail.com)
