# SunPack v1.5.11 worker vs. 7-Zip 26.07

[简体中文](zh-CN/benchmark_worker_vs_7z_300m.md) | **English** | [繁體中文](zh-TW/benchmark_worker_vs_7z_300m.md) | [日本語](ja/benchmark_worker_vs_7z_300m.md) | [한국어](ko/benchmark_worker_vs_7z_300m.md)

## Results with synchronized output

The native worker had a lower minimum time in **all 18 cases** and was faster in 269 of 270 pairs. The sum of the case minima was **3,565.67 ms** for the worker and **11,489.92 ms** for 7-Zip (69.0% less time). This sum gives each case one run at its minimum time. It does not represent a concurrent batch or predict performance on a particular archive collection.

[Raw paired measurements (CSV)](worker-vs-7z-300m-v1.5.11.csv) · [Benchmark source](../benchmarks/scenarios/worker_300m.py)

| Format | Worker ms | 7-Zip total ms | Process ms | Sync ms | Time ratio | Worker RSS MiB | 7-Zip RSS MiB | Worker faster |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 7z split | 176.55 | 283.01 | 195.90 | 87.11 | 0.624 | 253.64 | 458.45 | 15/15 |
| 7z non-solid | 85.27 | 325.24 | 238.05 | 87.19 | 0.262 | 68.86 | 308.13 | 15/15 |
| 7z solid | 177.50 | 289.81 | 196.86 | 88.04 | 0.612 | 253.43 | 458.40 | 15/15 |
| BZip2 | 696.25 | 2,857.99 | 2,777.26 | 80.74 | 0.244 | 64.73 | 12.71 | 15/15 |
| Gzip | 75.47 | 286.98 | 189.74 | 90.17 | 0.263 | 16.95 | 8.29 | 15/15 |
| RAR5 split | 117.05 | 813.48 | 727.68 | 83.49 | 0.144 | 85.05 | 40.57 | 15/15 |
| RAR4 non-solid | 80.23 | 257.37 | 167.38 | 88.46 | 0.312 | 21.69 | 11.55 | 15/15 |
| RAR4 solid | 508.70 | 690.54 | 603.61 | 84.32 | 0.737 | 22.50 | 12.32 | 15/15 |
| RAR5 non-solid | 77.39 | 267.54 | 170.95 | 84.76 | 0.289 | 51.54 | 39.70 | 15/15 |
| RAR5 solid | 160.50 | 797.42 | 707.96 | 84.82 | 0.201 | 51.59 | 40.55 | 15/15 |
| TAR | 74.16 | 198.47 | 104.95 | 87.43 | 0.374 | 16.66 | 7.39 | 15/15 |
| TBZ2 | 687.68 | 2,874.71 | 2,791.79 | 82.07 | 0.239 | 64.74 | 12.71 | 15/15 |
| TGZ | 74.88 | 277.13 | 189.49 | 80.87 | 0.270 | 16.94 | 8.30 | 15/15 |
| TXZ | 150.82 | 254.08 | 165.03 | 80.34 | 0.594 | 384.64 | 458.60 | 15/15 |
| TZST | 99.18 | 247.49 | 154.26 | 88.38 | 0.401 | 18.84 | 9.88 | 15/15 |
| XZ | 153.92 | 256.84 | 169.54 | 85.90 | 0.599 | 382.17 | 458.60 | 15/15 |
| ZIP | 74.12 | 268.23 | 182.23 | 86.00 | 0.276 | 19.06 | 8.08 | 15/15 |
| ZST | 95.98 | 243.57 | 153.77 | 88.05 | 0.394 | 19.12 | 9.88 | 14/15 |

BZip2 and TBZ2 contain the same compressed data. With the cases shuffled each round, the worker minima were **696.25 ms** and **687.68 ms** respectively. The gap was 1.2% relative to TBZ2. The final column counts individual pairs in which the worker was faster.

Each time and memory column reports its own minimum over 15 runs. For memory, take the highest sampled resident set size (RSS) in each run and then the lowest of those 15 peaks. Divide the worker minimum by the corresponding 7-Zip minimum for each ratio. Compute the 7-Zip total **per run** before taking the minimum. The lowest process time, sync time and peak RSS can come from different runs, so adding the two time minima can understate the fastest actual total.

## What the timer covers

1. Each case had its own worker process. After its ready message, the harness reused that process once per round. It timed each request from just before sending it until the worker returned the result, including file writeback and directory synchronization. The worker received an archive descriptor directly. CLI discovery, Watch and worker startup are outside this measurement.
2. Each reference run started a new `7z.exe x -y -bd -bso0` process. Timing began before launch. After a successful exit, the harness reopened the output files and used `NtFlushBuffersFileEx` with `FLUSH_FLAGS_NO_SYNC` for file writeback, falling back to `FlushFileBuffers` when unsupported. It then called `FlushFileBuffers` on the output parent, root and subdirectories, following the worker's synchronization policy. The total includes reopening files and these extra calls. Power-loss survival was not tested.
3. Each of the 15 rounds covered all 18 cases once. We initialized Python 3.10.11’s `random.Random(20270101)` once. Each round shuffled a fresh copy of the sorted case keys with that generator. For each case the two tools ran consecutively on the same archive in separate empty directories. In round 1 the worker went first for even zero-based indices in the sorted list. Each case switched its starting tool every round, giving each tool nine first turns per round. Only one extraction ran at a time. There were no warmups or cache resets. All measurements were retained. Fixture creation, output checks and cleanup were outside the timers.
4. The harness sampled the target process's working set every 20 ms. Each run contributed its highest observed sample. Python and the system file cache were excluded. Brief peaks may be missed. The worker RSS covers only the active worker. Other idle workers are excluded.
5. All 540 extractions reported success and matched the expected file counts and byte totals. Compressed TAR cases stopped after the outer layer, producing one 314,575,360-byte TAR. Other cases produced two files totaling 314,572,800 bytes. The benchmark did not compare contents byte by byte.

## Inputs and environment

- Measured 2027-01-01 on Windows 11 x64 build 26200, MSI Vector GP78HX 13VI, Core i9-13980HX (24 cores, 32 logical processors), 31.77 GiB RAM, Balanced power plan. Input and output shared the C: NTFS volume on a Samsung MZVL21T0HCLR-00B00 NVMe SSD. Writeback and available disk space can affect results.
- The local x64 Release worker used the [v1.5.11 source](https://github.com/Qinjingxue/Sunpack/tree/v1.5.11) with `SUP7Z_DEBUG` off. The same official [7-Zip 26.07 x64](https://github.com/ip7z/7zip/releases/tag/26.07) executable and DLL created the 7z, ZIP, TAR, Gzip, BZip2 and XZ samples, listed the archives and performed all reference extractions. RAR 6.22 created RAR4/5. Zstandard 1.5.7 compressed TAR at level 3.
- The freshly generated `few_large` payload contains two 150 MiB files. One repeats `sunpack-benchmark\n` in 1 MiB chunks. The other uses pseudorandom bytes seeded with `20260729`. The generator first consumes eight 1 KiB files from that random stream. Those files are excluded from the archives. No encryption, carriers, nested archives or missing parts were added.

| Format | Method and options | Volumes | Archive bytes | % of payload |
| --- | ---: | ---: | ---: | ---: |
| 7z split | LZMA2 · `-v16m` | 10 | 157,320,671 | 50.01% |
| 7z solid | LZMA2 · `-ms=on` | 1 | 157,320,671 | 50.01% |
| 7z non-solid | LZMA2 · `-ms=off` | 1 | 157,319,995 | 50.01% |
| ZIP | Deflate / Store | 1 | 157,703,555 | 50.13% |
| RAR5 split | RAR5 · `-v16m` | 10 | 157,594,577 | 50.10% |
| RAR5 solid | RAR5 · `-ma5 -s` | 1 | 157,592,751 | 50.10% |
| RAR5 non-solid | RAR5 · `-ma5 -s-` | 1 | 157,295,918 | 50.00% |
| RAR4 solid | RAR4 · `-ma4 -s` | 1 | 157,769,630 | 50.15% |
| RAR4 non-solid | RAR4 · `-ma4 -s-` | 1 | 157,365,992 | 50.03% |
| TAR | TAR | 1 | 314,575,360 | 100.00% |
| Gzip / TGZ | TAR + Deflate | 1 | 157,773,340 | 50.15% |
| BZip2 / TBZ2 | TAR + BZip2 | 1 | 158,006,005 | 50.23% |
| XZ / TXZ | TAR + LZMA2 | 1 | 157,321,248 | 50.01% |
| ZST / TZST | TAR + Zstandard · `-3` | 1 | 157,305,941 | 50.01% |

Archive sizes sum all volumes. Percentages use the 300 MiB payload as denominator. TGZ, TBZ2, TXZ and TZST are copies of the corresponding compressed TAR streams, so these pairs share data and codecs.

## Reproduce

Use a checkout containing this document and the paired-run option. Follow the [Windows setup guide](development_setup.md) and build with `.\scripts\setup_windows_dev.ps1 -BuildProfile release`. To use the tagged binary, point `--worker` at the x64 v1.5.11 worker. Keep the current benchmark script because the paired option was added after the tag. Confirm that both the executable and DLL below report 26.07. If the tools directory holds an older version, set the variable to a separate 26.07 executable with its matching DLL.

```powershell
$env:SUNPACK_BENCHMARK_7Z = (Resolve-Path .\tools\7z.exe).Path
& $env:SUNPACK_BENCHMARK_7Z i | Select-Object -First 7
uv run --locked --extra test python -m benchmarks worker format-matrix `
  --paired-7z --worker .cache/native/x64/release/sevenzip_bridge/Release/sunpack_sevenzip_worker.exe `
  --formats 7z-split,7z,bz2,gz,rar-split,rar4,rar,tar,tbz2,tgz,txz,tzst,xz,zip,zst `
  --small-files 8 --large-files 2 --large-file-mib 150 `
  --runs 15 --shuffle-seed 20270101 --warmups 0 --sample-ms 20 --rebuild-corpus
```

The run writes `benchmarks/results/worker-300m/<run>/result.json`. Join `rows` and `stock_7z_rows` by `case` and `run`. The CSV follows execution order. Both `round` and `position` within a round start at 1. It uses `worker_first=1` when the worker ran first. Use `seconds × 1000` and `peak_rss_mib` for each side. On the 7-Zip side, `seconds` already includes `sync_seconds`. Check that all 18 cases are present and every reference row is comparable.
