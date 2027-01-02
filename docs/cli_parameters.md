# CLI parameter reference

[简体中文](zh-CN/cli_parameters.md) | **English** | [繁體中文](zh-TW/cli_parameters.md) | [日本語](ja/cli_parameters.md) | [한국어](ko/cli_parameters.md)

```powershell
sunpack.exe <command> [options] [paths...]
```

Top-level commands:

| Command | Purpose |
| --- | --- |
| `extract`, `e` | Scan, identify, extract, verify, post-process, and clean up. |
| `watch`, `w` | Monitor directories and process files automatically once they are stable. |
| `scan`, `s` | Read-only archive discovery and password confirmation. |
| `password`, `pw` | Show, append, or edit passwords. |
| `config`, `cfg` | Show, validate, or edit configuration. |
| `daemon`, `d` | Control the daemon and logon startup. |
| `doctor`, `doc` | Read-only check of configuration and runtime environment. |
| `version`, `ver` | Print the installed SunPack version. |

Full names and the listed aliases are both supported syntax. Options accept only the short forms listed below; long options are not supported. JSON `command` fields always use the full command name. `-p` supplies a password; `-P` supplies a password file. `-f` enables flattening; `-nf` disables it. Separate options from their values, for example `-r 3` and `-c r`.

Passwords must use `-p PASSWORD` with a separate value; attached forms are not supported. The next token is taken literally, even if it starts with `-`. `-pa` on its own controls the exit pause.

Short command examples:

```powershell
sunpack e D:\Downloads -o E:\Output -r "*" -c r -d -P D:\pw.txt -npa
sunpack s D:\Downloads -v -d -j
sunpack w add D:\Downloads -o E:\Output -R -d
sunpack w ls
sunpack w st
```

## Common output options

These options apply to `extract` and `scan`:

| Option | Description |
| --- | --- |
| `-R` | Discover input subdirectories; independent of nested extraction with `-r`. |
| `-j` | Output results as JSON; suitable for scripting. |
| `-v` | Output more detection and diagnostic detail. |
| `-pa` | Wait for Enter before exiting. For `extract`, pause only on failure. |
| `-npa` | Do not pause after the command finishes. |

`extract` and `scan` use high process priority while any foreground archive request is active. After the last foreground request finishes, an active Watch retains foreground priority until its idle deadline; without Watch, the shared runtime and native worker immediately return to the configured `runtime.process_mode`. Watch cache cleanup follows `watch.runtime_cache_cleanup_idle_seconds`.

`password show` supports only `-j` plus the password input options; `config` supports `-j`. JSON results use a unified outer set of fields: `command`, `inputs`, `summary`, `errors`, `items`, `tasks`, `logs`; each command fills `items` or `tasks` according to its own semantics.

When `scan`, `extract`, `watch add` or `watch remove` returns `inputs.paths`, these are the resolved paths used by the command. If setup fails before resolving the paths, `inputs` can be empty. Numeric `-r` overrides in `inputs.config_overrides.recursive_extract` use decimal strings.

For `extract` and `scan`, normal text goes to stdout and errors go to stderr. `[Scan error]` identifies filesystem scan failures; `[Extraction failed]` identifies archive processing failures. `[Scan incomplete]` means some paths could not be read and the discovered results may be incomplete. Readable inputs are still processed. `-j` emits the JSON result without these text messages.

JSON `summary.scan_error_count` counts distinct filesystem scan failures in the report. Each diagnostic records the affected path, filesystem operation, and error detail.

`extract -j` reports archive and input failures in `tasks[].failures`. `scan -j` reports a logical archive error as `items[].error` and `items[].error_kind`; it does not expose the internal worker evidence or recovery preview. Scan fields are sparse: byte ranges appear for range inputs or embedded extents, and volume fields only for actual volume layouts or confirmed missing volumes. Internal unknown completeness is omitted; unresolved volume attempt plans use `pending` (or `missing` when confirmed). Retained extraction outputs are listed in `summary.recovered_outputs`.

For `extract -j`, `summary` holds all batch counts. `failed_count` counts failed archives, `input_error_count` counts invalid inputs such as unsupported filesystem objects, and `scan_error_count` counts filesystem scan errors. Text output labels invalid inputs with `[Input error]`. Scan details appear in `summary.scan_failures`. All three error categories appear in `errors` and cause a nonzero exit code even when other archives succeed. A recovered output with a `warning_index` points to the corresponding entry in `tasks[0].failures`, counting from zero.

## extract

Usage:

```powershell
sunpack.exe extract [options] <paths...>
```

`paths` may be one or more files or directories. Directories are scanned shallowly by default; `-R` includes their subdirectories.

Options:

| Option | Description |
| --- | --- |
| `-p PASSWORD` | Provide one extraction password; may be repeated. |
| `-P PASSWORD_FILE` | Read passwords from a text file, one per line. |
| `-a` | Prompt for passwords interactively in the terminal; an empty line ends input. |
| `-d` | Use Embedded as the sole archive discovery entry. The first round scans all input files without filesystem scan filters; nested rounds retain filesystem filtering, `embedded_scan.recursive_candidate_ratio`, recursion depth and authorization. Selected files receive full-file scanning. |
| `-r VALUE` | Override the number of nested extraction rounds; accepts a positive integer, `*`, or `?`. |
| `-c VALUE` | Override how the original archive is handled on success: `d` delete, `r` Recycle Bin, `k` keep. |
| `-o OUTPUT_DIR` | Set the output root; relative paths are resolved against the current command directory. |
| `-f` | Lift the contents of a single top-level directory after extraction. |
| `-nf` | Keep the extracted directory structure. |

When `-o` is given, results land under "output root / the input path relative to its common root / archive name"; when it is omitted, results land next to the archive. When a nested archive is produced inside the output root, the sub-archive still computes its own output location from where it sits.

Values for `-r`:

- A positive integer such as `1`, `2`, `3`: a fixed number of recursive rounds.
- `*`: keep recursing while each round produces new processable nested archives.
- `?`: ask whether to continue after each round that produces new processable nested archives.

Examples:

```powershell
sunpack.exe extract D:\Downloads
sunpack.exe extract D:\A.7z -p 123456 -p secret
sunpack.exe extract D:\Archives -P .\passwords.txt -c r
sunpack.exe extract D:\Nested -r * -nf
sunpack.exe extract -d D:\MaybeArchive.bin
sunpack.exe extract D:\Archives -o E:\Unpacked
```

Exit codes:

- `0`: all tasks succeeded completely.
- `1`: at least one task failed.
- `2`: argument, path, or configuration error.
- `3`: runtime exception.
- `4`: no task failed, but at least one task only partially succeeded.

Extraction displays a tree of logical task scopes. Each carrier segment and nested archive owns its status, progress, and errors. Redirected output prints each complete tree when its root finishes; the final summary is unchanged.

## scan

Usage:

```powershell
sunpack.exe scan [options] <paths...>
```

`scan` shares extract's discovery, input planning, and password confirmation. Results are grouped by physical file and logical segment, showing only obtained format, range, volume, password, and error facts. Ordinary archives omit ranges; carriers show `[start, end)`, with `?` for an unknown end and a tree for multiple segments. Known encryption without a confirmed password is shown as “Password: not in password list”, without a duplicate password error; confirmed passwords are printed directly.

Ambiguous volumes retain compact slot candidates and layouts, without expanding combinations, and remain pending actual extraction. A bounded password test does not establish archive integrity or validate an entire volume set. Scan does not extract, create output directories, inspect contents that require extraction, verify outputs, flatten directories, or clean source files.

The password input options are shared with extract. `-v` adds existing discovery sources without extra analysis; `-j` independently selects the output format.

`-d` uses full-file Embedded discovery instead of the normal Relations/Detection prepass and disables filesystem scan filters for this request. Embedded reuses the existing password and volume resolver after discovering anchors. `-R` determines the directory scope. Each CLI request uses its own arguments, even when it shares a runtime with deep monitoring of the same input directory.

Examples:

```powershell
sunpack.exe scan D:\Downloads
sunpack.exe scan D:\Downloads -d -j
sunpack.exe scan D:\Downloads -v
```

## watch

Usage:

```powershell
sunpack.exe watch <add|remove|list|enable|disable|reload|relog|status> [options]
```

`watch add -j` reports paths in `summary.added`, `summary.updated` and `summary.rejected`. `watch remove -j` uses `summary.removed`. When Watch is running, `summary.apply` contains `applied` and `generation`. Otherwise it is `null`.

Monitored roots are stored in `sunpack_watch_roots.txt` inside the program resource directory. The format is `input directory | output root | deep_detect | initial_scanned | recursive | enabled`. Set the final column to `true` to monitor the folder or `false` to keep it disabled.

```text
C:\Downloads | | false | false | false | true
E:\Archives | E:\Output | false | false | false | true
F:\Incoming | . | true | false | true | true
G:\Incoming | | true | false | false | false
```

With an empty output column, extraction writes beside each archive. With `-o`, a relative output path is resolved against that input directory and persisted as an absolute path. The output root may be on a different drive. Both input and output folders must be on NTFS or ReFS volumes with extended attributes (EA). Input volumes also need a readable USN Journal. Each root defaults to scanning its direct files. Use `-R` to include subdirectories.

`deep_detect` accepts `true` or `false`; an empty value defaults to `false`. This mode belongs to the input directory. Different input roots may share an output root and use different modes. Nested extraction, password retries, and crash recovery retain the original input root and use its configured mode. Deep mode disables all filesystem scan filters for that root's requests. Editing the column triggers configuration reload; `watch reload` also applies it.

`initial_scanned` records completion of the first candidate scan and defaults to `false` when empty. Startup and live reload automatically scan roots marked `false` and write `true` after queuing candidates, without waiting for extraction success. New roots and changed input paths start at `false`; output or deep-mode edits preserve the flag. Existing roots still recover offline changes through USN. Scan-state-only edits, reordered roots, comments, and equivalent path spellings do not restart the scheduler.

Subcommands and options:

| Subcommand | Option | Description |
| --- | --- | --- |
| `enable`, `ea` | — | Enable monitoring without changing the daemon lifecycle. |
| `add PATH...` | `-o DIR` | Add a monitored root; only one path may be added at a time. |
| `add PATH...` | `-R` | Enable recursive discovery for the monitored root. |
| `add PATH...` | `-d` | Persist `deep_detect=true` for each input root; update already registered roots too. |
| `remove PATH...`, `rm PATH...` | — | Remove a monitored root by input directory. |
| `list`, `ls` | — | List the persisted input directories. |
| `reload`, `rl` | — | Re-read the configuration and monitored roots. |
| `relog`, `rlg` | — | Rebuild logs. |
| `disable`, `da` | — | Persistently pause monitoring; keep the daemon and tray running. |
| `status`, `st` | — | Show the current Watch phase. In JSON, `running` indicates whether the daemon is running, `enabled` is the saved monitoring switch even while stopped, and `phase` gives the current state. |

`enable` resumes monitoring. `disable` persists across process restarts; resuming skips new changes made while paused. Restarting a daemon while monitoring is enabled still recovers offline changes. Writing, moving, or modifying a file triggers an active cycle. New candidates have no initial delay; subsequent content changes adapt the quiet window to observed write intervals, without a fixed minimum or maximum wait. Ready files are submitted for processing. The arrival of a new volume or a change in password sources reactivates the affected tasks.

`add`'s `-o` can only be used together with a single input directory. Adding the same input directory again does not change the existing output mapping; you must `remove` and then `add` to update the mapping. The output roots of different monitored roots must not be strict ancestors or descendants of one another; the same output root may be shared.

Adding a new root without `-d` leaves deep mode disabled. Re-adding an existing root without the flag preserves its mode; set the third column to `false` or leave it empty to disable deep mode.

```powershell
sunpack.exe watch add D:\Downloads -d
sunpack.exe daemon start
```

The directory and directory-background context menus offer direct extraction, recursive extraction, password-prompted extraction, watch, recursive watch, and unwatch. The two file extraction entries enable `-d` by default.

## daemon (alias d)

```powershell
sunpack.exe daemon <start|stop|startup>
sunpack.exe daemon startup <enable|disable|status>
```

`start` starts the daemon and restores the saved monitoring state. `stop` waits for daemon shutdown without changing that state. `start -nt` suppresses the tray for this daemon session. `startup` manages the current user's logon startup entry. `stop` accepts `-j` and `-h`.

“Watch this folder” runs `watch add` followed by `daemon start`; it does not override a saved pause.

## password

Usage:

```powershell
sunpack.exe password <show|s|add|edit|e> [options]
```

Options:

| Option | Description |
| --- | --- |
| `-j` | Output the password source summary as JSON. |
| `-p PASSWORD` | Provide a password; may be repeated. |
| `-P PASSWORD_FILE` | Read passwords from a text file, one per line. |
| `-a` | Prompt for passwords interactively in the terminal. |

`password show` summarizes global candidates. Extraction uses matching directory passwords, CLI input, the current clipboard, global passwords, clipboard history, and recent successes in that order. Repeated values are removed, and an empty password is tried first when needed.

Show, append, or edit passwords. Supply a directory with `-p PATH` to scope an appended password. Repeat `-p` for multiple directories. A relative path is resolved against the current directory. Omitting `-p` saves a global password. `edit` opens the password file in the default text editor.

Examples:

```powershell
sunpack.exe password show
sunpack.exe pw add example -p .\Archives
sunpack.exe password edit
sunpack.exe password show -p 123456
sunpack.exe password show -P .\passwords.txt -j
```

## config

Usage:

```powershell
sunpack.exe config <show|s|validate|v|edit|e> [-j]
```

| Subcommand | Description |
| --- | --- |
| `show` / `s` | Print the effective configuration currently loaded. |
| `validate` / `v` | Validate the JSON, field values, detection rule names, and rule configuration. |
| `edit` / `e` | Use the default text editor to open the ordinary user configuration. |

After loading the configuration, `config validate -j` reports rule validation in `items[0].ok` and `items[0].errors`. If the file could not be loaded, `items` is empty and the top-level `errors` explains why.

Options:

| Option | Description |
| --- | --- |
| `-j` | Output the result as JSON. |

Examples:

```powershell
sunpack.exe config show
sunpack.exe config validate
sunpack.exe config validate -j
```

## doctor

Usage:

```powershell
sunpack.exe doctor [-j]
sunpack.exe doc [-j]
```

`doctor` checks the configuration, runtime, SevenZip worker, Windows notifications and configured watch roots. For installed packages it also checks the data directory, Watch Broker service registration, the current user’s PATH, Explorer menus and Windows startup settings. Toast reports notification initialization and activation registration as one item. Disabled notifications are skipped. Missing watch roots produce warnings. The command does not start monitoring, extract archives, send notifications or modify the registry. It exits with `1` if any check fails and `0` otherwise.

## version

Usage:

```powershell
sunpack.exe version
```

`version` reads `VERSION.txt` next to the running SunPack executable and prints the value after `version=`. The packaged executable can also be invoked as `sunpack.exe version`.

## Windows context menu

Select **Context menu** in the SunPack sidebar to choose items for files, folders and folder backgrounds. Turning off every item on a tab removes the corresponding sunpack entry from Explorer. The main button and the following commands toggle the menu without changing your selections.

```powershell
.\SunPackGUI.exe --context-menu enable
.\SunPackGUI.exe --context-menu disable
```

The command runs without opening a window. A process exit code of zero indicates success. For a development build, pass `--app-root` and `--cli` to specify the application directory and launcher.

The folder and folder-background menus offer "Extract files in this folder" and "Enter password to extract files in this folder", plus watch and unwatch actions. The menu for any file offers "Extract this file" and "Enter password to extract this file", equivalent to:

```text
extract "%1" -d -pa
extract "%1" -a -d -pa
```

Output lands next to the archive by default.

`watch add DIR -R` enables recursive discovery for that root. Omitted optional columns use their default values. Split volumes may span subdirectories within one scope; separate roots remain independent. Watch outputs go directly to the root’s mapped output directory. CLI outputs default beside each archive, or beside the entry volume for a split archive. Pipeline output subtrees are protected from Watch, including later files added there.
