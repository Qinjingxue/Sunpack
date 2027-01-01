# SunPack v1.5.11 worker vs. 7-Zip 26.07

[简体中文](zh-CN/benchmark_worker_vs_7z_300m.md) | **English** | [繁體中文](zh-TW/benchmark_worker_vs_7z_300m.md) | [日本語](ja/benchmark_worker_vs_7z_300m.md) | [한국어](ko/benchmark_worker_vs_7z_300m.md)

## Results with synchronized output

The native worker had a lower median time in **all 18 cases** and was faster in 269 of 270 pairs. The sum of the case medians was **4,110.31 ms** for the worker and **12,223.47 ms** for 7-Zip (66.4% less time). This sum gives each case one run at its median time. It does not represent a concurrent batch or predict performance on a particular archive collection.

[Raw paired measurements (CSV)](worker-vs-7z-300m-v1.5.11.csv) · [Benchmark source](../benchmarks/scenarios/worker_300m.py)

| Format | Worker ms | 7-Zip total ms | Process ms | Sync ms | Time ratio | Worker RSS MiB | 7-Zip RSS MiB | Worker faster |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 7z split | 218.14 | 343.21 | 203.17 | 140.88 | 0.636 | 257.69 | 458.46 | 15/15 |
| 7z non-solid | 91.21 | 344.58 | 245.92 | 93.04 | 0.265 | 82.77 | 308.14 | 15/15 |
| 7z solid | 204.10 | 300.93 | 204.16 | 94.47 | 0.678 | 253.62 | 458.40 | 15/15 |
| BZip2 | 720.28 | 2,918.23 | 2,827.39 | 89.59 | 0.247 | 64.77 | 12.72 | 15/15 |
| Gzip | 144.51 | 341.57 | 197.88 | 143.09 | 0.423 | 17.01 | 8.30 | 15/15 |
| RAR5 split | 133.78 | 871.78 | 751.66 | 100.30 | 0.153 | 86.48 | 40.58 | 15/15 |
| RAR4 non-solid | 149.59 | 316.00 | 174.25 | 144.11 | 0.473 | 25.70 | 11.59 | 15/15 |
| RAR4 solid | 536.57 | 728.57 | 630.63 | 92.63 | 0.736 | 22.55 | 12.33 | 15/15 |
| RAR5 non-solid | 145.41 | 319.12 | 178.97 | 144.71 | 0.456 | 52.00 | 39.70 | 15/15 |
| RAR5 solid | 178.94 | 862.41 | 735.15 | 139.22 | 0.207 | 55.80 | 40.57 | 15/15 |
| TAR | 79.82 | 211.10 | 111.84 | 97.45 | 0.378 | 20.63 | 7.39 | 15/15 |
| TBZ2 | 725.04 | 2,944.82 | 2,834.80 | 91.24 | 0.246 | 64.81 | 12.72 | 15/15 |
| TGZ | 79.40 | 290.79 | 196.26 | 92.41 | 0.273 | 17.00 | 8.30 | 15/15 |
| TXZ | 157.89 | 266.78 | 173.34 | 91.97 | 0.592 | 384.79 | 458.61 | 15/15 |
| TZST | 105.69 | 255.91 | 162.03 | 94.05 | 0.413 | 18.88 | 9.89 | 15/15 |
| XZ | 211.79 | 320.09 | 175.94 | 139.28 | 0.662 | 384.66 | 458.61 | 15/15 |
| ZIP | 83.54 | 288.58 | 192.43 | 93.32 | 0.289 | 19.13 | 8.09 | 15/15 |
| ZST | 144.61 | 299.01 | 159.60 | 141.13 | 0.484 | 19.16 | 9.88 | 14/15 |

BZip2 and TBZ2 contain the same compressed data. With the cases shuffled each round, the worker medians were **720.28 ms** and **725.04 ms** respectively. The gap was 0.7% relative to TBZ2. The final column counts individual pairs in which the worker was faster.

Each time column reports the median of 15 runs, the eighth value in ascending order. For RSS, take the peak sample from each run and then the median of those 15 peaks. Ratios divide the worker median by the corresponding 7-Zip median. Compute the 7-Zip total for each run before taking its median. The process and sync medians may therefore sum to a different value.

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
