# SunPack v1.5.11 worker vs. 7-Zip 26.07

[简体中文](zh-CN/benchmark_worker_vs_7z_300m.md) | **English** | [繁體中文](zh-TW/benchmark_worker_vs_7z_300m.md) | [日本語](ja/benchmark_worker_vs_7z_300m.md) | [한국어](ko/benchmark_worker_vs_7z_300m.md)

## Results with synchronized output

The native worker had a lower median time in **15 of 18 cases** and was faster in 171 of 198 pairs. The sum of the case medians was **9,731.33 ms** for the worker and **12,468.61 ms** for 7-Zip (22.0% less time). This sum gives each case one run at its median time. It does not represent a concurrent batch or predict performance on a particular archive collection.

[Raw paired measurements (CSV)](worker-vs-7z-300m-v1.5.11.csv) · [Benchmark source](../benchmarks/scenarios/worker_300m.py)

| Format | Worker ms | 7-Zip total ms | Process ms | Sync ms | Time ratio | Worker RSS MiB | 7-Zip RSS MiB | Worker faster |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 7z split | 493.83 | 348.36 | 210.76 | 133.20 | 1.418 | 254.04 | 458.45 | 5/11 |
| 7z non-solid | 210.21 | 408.75 | 251.97 | 156.54 | 0.514 | 82.50 | 308.13 | 11/11 |
| 7z solid | 493.32 | 321.89 | 210.79 | 117.96 | 1.533 | 257.24 | 458.41 | 3/11 |
| BZip2 | 2,526.31 | 2,861.23 | 2,769.98 | 90.96 | 0.883 | 64.19 | 12.73 | 11/11 |
| Gzip | 147.46 | 355.79 | 205.00 | 151.06 | 0.414 | 16.59 | 8.30 | 11/11 |
| RAR5 split | 464.17 | 865.45 | 741.73 | 117.70 | 0.536 | 85.23 | 40.59 | 11/11 |
| RAR4 non-solid | 250.51 | 338.28 | 187.07 | 150.22 | 0.741 | 25.35 | 11.59 | 8/11 |
| RAR4 solid | 2,732.70 | 723.49 | 610.76 | 98.98 | 3.777 | 22.08 | 12.34 | 2/11 |
| RAR5 non-solid | 174.23 | 314.51 | 185.13 | 126.21 | 0.554 | 51.68 | 39.70 | 11/11 |
| RAR5 solid | 448.11 | 831.19 | 726.88 | 100.37 | 0.539 | 51.79 | 40.57 | 11/11 |
| TAR | 153.50 | 287.16 | 126.58 | 158.00 | 0.535 | 20.05 | 7.39 | 10/11 |
| TBZ2 | 699.14 | 2,889.51 | 2,805.47 | 84.92 | 0.242 | 64.29 | 12.73 | 11/11 |
| TGZ | 141.13 | 345.81 | 205.97 | 142.76 | 0.408 | 16.62 | 8.30 | 11/11 |
| TXZ | 216.53 | 326.83 | 178.77 | 147.92 | 0.663 | 384.16 | 458.61 | 11/11 |
| TZST | 105.39 | 301.95 | 165.21 | 142.99 | 0.349 | 18.52 | 9.89 | 11/11 |
| XZ | 215.80 | 288.87 | 177.55 | 110.09 | 0.747 | 384.17 | 458.61 | 11/11 |
| ZIP | 152.63 | 354.09 | 198.91 | 150.72 | 0.431 | 19.01 | 8.09 | 11/11 |
| ZST | 106.37 | 305.44 | 168.03 | 145.25 | 0.348 | 18.56 | 9.89 | 11/11 |

The worker was slower on split 7z, solid 7z and solid RAR4. On solid RAR4, the first two runs took about 553 ms each and the next nine took 2,664–2,770 ms. BZip2 and TBZ2 carried identical bytes, yet the worker medians were 2,526 and 699 ms. Cases ran at different times, so this run cannot isolate a codec or version effect.

All times and sampled peak resident set sizes (RSS) are medians of 11 observations. The time ratio is worker time divided by 7-Zip total time. The process and sync columns break down 7-Zip time. Each total is computed **before** taking the median, so the two component medians may not add up to it.

## What the timer covers

1. Each case used a fresh worker process. After the ready message, the harness sent 11 extraction requests to that process. It timed each request from just before sending it until the worker returned the result, including file writeback and directory synchronization. The worker received an archive descriptor directly. CLI discovery, Watch and worker startup are outside this measurement.
2. Each reference run started a new `7z.exe x -y -bd -bso0` process. Timing began before launch. After a successful exit, the harness reopened the output files and used `NtFlushBuffersFileEx` with `FLUSH_FLAGS_NO_SYNC` for file writeback, falling back to `FlushFileBuffers` when unsupported. It then called `FlushFileBuffers` on the output parent, root and subdirectories, following the worker's synchronization policy. The total includes reopening files and these extra calls. Power-loss survival was not tested.
3. Both sides extracted the same archive into separate empty directories. Cases ran in sorted CSV case-key order. The worker ran first in the first pair. The starting side alternated between pairs and between cases. There were no warmups or cache resets. All runs were retained. Fixture creation, output checks and cleanup were outside the timers.
4. The harness sampled the target process's working set every 20 ms. Each run contributed its highest observed sample. Python and the system file cache were excluded. Brief peaks may be missed.
5. All 396 extractions reported success and matched the expected file counts and byte totals. Compressed TAR cases stopped after the outer layer, producing one 314,575,360-byte TAR. Other cases produced two files totaling 314,572,800 bytes. The benchmark did not compare contents byte by byte.

## Inputs and environment

- Measured 2027-01-01 on Windows 11 x64 build 26200, MSI Vector GP78HX 13VI, Core i9-13980HX (24 cores, 32 logical processors), 31.77 GiB RAM, Balanced power plan. Input and output shared the C: NTFS volume on a Samsung MZVL21T0HCLR-00B00 NVMe SSD. Writeback and available disk space can affect results.
- The local x64 Release worker used the [v1.5.11 source](https://github.com/Qinjingxue/Sunpack/tree/v1.5.11) with `SUP7Z_DEBUG` off. The same official [7-Zip 26.07 x64](https://github.com/ip7z/7zip/releases/tag/26.07) executable and DLL created the 7z, ZIP, TAR, Gzip, BZip2 and XZ samples, listed the archives and performed all reference extractions. RAR 6.22 created RAR4/5. Zstandard 1.5.7 compressed TAR at level 3.
- The freshly generated `few_large` payload contains two 150 MiB files. One repeats `sunpack-benchmark\n` in 1 MiB chunks. The other uses pseudorandom bytes seeded with `20260729`. The generator first consumes eight 1 KiB files from that random stream. Those files are excluded from the archives. No encryption, carriers, nested archives or missing parts were added.

| Format | Method and options | Volumes | Archive bytes | % of payload |
| --- | ---: | ---: | ---: | ---: |
| 7z split | LZMA2 · `-v16m` | 10 | 157,320,673 | 50.01% |
| 7z solid | LZMA2 · `-ms=on` | 1 | 157,320,673 | 50.01% |
| 7z non-solid | LZMA2 · `-ms=off` | 1 | 157,319,998 | 50.01% |
| ZIP | Deflate / Store | 1 | 157,703,555 | 50.13% |
| RAR5 split | RAR5 · `-v16m` | 10 | 157,594,577 | 50.10% |
| RAR5 solid | RAR5 · `-ma5 -s` | 1 | 157,592,751 | 50.10% |
| RAR5 non-solid | RAR5 · `-ma5 -s-` | 1 | 157,295,918 | 50.00% |
| RAR4 solid | RAR4 · `-ma4 -s` | 1 | 157,769,630 | 50.15% |
| RAR4 non-solid | RAR4 · `-ma4 -s-` | 1 | 157,365,992 | 50.03% |
| TAR | TAR | 1 | 314,575,360 | 100.00% |
| Gzip / TGZ | TAR + Deflate | 1 | 157,773,334 | 50.15% |
| BZip2 / TBZ2 | TAR + BZip2 | 1 | 158,006,017 | 50.23% |
| XZ / TXZ | TAR + LZMA2 | 1 | 157,321,260 | 50.01% |
| ZST / TZST | TAR + Zstandard · `-3` | 1 | 157,305,942 | 50.01% |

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
  --runs 11 --warmups 0 --sample-ms 20 --rebuild-corpus
```

The run writes `benchmarks/results/worker-300m/<run>/result.json`. Join `rows` and `stock_7z_rows` by `case` and `run`. The CSV numbers rounds from 1 and uses `worker_first=1` when the worker ran first. Use `seconds × 1000` and `peak_rss_mib` for each side. On the 7-Zip side, `seconds` already includes `sync_seconds`. Check that all 18 cases are present and every reference row is comparable.
