# CLI 参数说明

**简体中文** | [English](../cli_parameters.md) | [繁體中文](../zh-TW/cli_parameters.md) | [日本語](../ja/cli_parameters.md) | [한국어](../ko/cli_parameters.md)

```powershell
sunpack.exe <command> [options] [paths...]
```

顶层命令：

| 命令 | 作用 |
| --- | --- |
| `extract`, `e` | 扫描、识别、解压、校验、后处理和清理。 |
| `watch`, `w` | 监控目录，文件稳定后自动处理。 |
| `scan`, `s` | 只读扫描归档并确认密码。 |
| `password`, `pw` | 显示、追加或编辑密码。 |
| `config`, `cfg` | 显示、校验或编辑配置。 |
| `daemon`, `d` | 启停后台进程及管理登录启动项。 |
| `doctor`, `doc` | 只读检查配置和运行环境。 |
| `version`, `ver` | 输出当前安装的 SunPack 版本号。 |

命令支持完整名称和列出的别名，选项仅接受下列短写，不支持长选项。简写输出的 JSON `command` 仍使用完整命令名。`-p` 是密码，`-P` 是密码文件；`-f` 启用扁平化，`-nf` 关闭扁平化。带值参数推荐分开写，例如 `-r 3`、`-c r`。

密码必须写成 `-p 密码`，中间用空格分隔，不支持紧贴或等号写法。`-p` 后的下一个参数按密码原文读取，即使以 `-` 开头。单独的 `-pa` 控制退出暂停。

常用简写示例：

```powershell
sunpack e D:\Downloads -o E:\Output -r "*" -c r -d -P D:\pw.txt -npa
sunpack s D:\Downloads -v -d -j
sunpack w add D:\Downloads -o E:\Output -R -d
sunpack w ls
sunpack w st
```

## 通用输出参数

这些参数用于 `extract`、`scan`：

| 参数 | 说明 |
| --- | --- |
| `-R` | 递归发现输入子目录；与嵌套解压的 `-r` 独立。 |
| `-j` | 以 JSON 格式输出结果，适合脚本调用。 |
| `-v` | 输出更多检测和诊断细节。 |
| `-pa` | 退出前等待回车。`extract` 仅在失败时等待。 |
| `-npa` | 命令结束后不暂停。 |

`extract` 和 `scan` 在有前台归档请求运行期间使用高进程优先级。最后一个前台请求结束后，如果 Watch 正在运行，则保留前台优先级直到 Watch 的空闲期限；没有运行 Watch 时，共享运行时和原生 worker 立即恢复配置中的 `runtime.process_mode`。Watch 缓存清理遵循 `watch.runtime_cache_cleanup_idle_seconds`。

`password show` 只支持 `-j` 以及密码输入参数；`config` 支持 `-j`。JSON 结果使用统一外层字段：`command`、`inputs`、`summary`、`errors`、`items`、`tasks`、`logs`；具体命令按语义填充 `items` 或 `tasks`。

`scan`、`extract`、`watch add` 和 `watch remove` 返回的 `inputs.paths` 是命令实际使用的绝对路径。路径解析前发生错误时，`inputs` 可以为空。数字形式的 `-r` 在 `inputs.config_overrides.recursive_extract` 中按十进制字符串输出。

`extract` 和 `scan` 的普通文本写入 stdout，错误写入 stderr。`[扫描错误]` 表示文件系统扫描失败，`[解压失败]` 表示归档处理失败；`[扫描不完整]` 表示部分路径无法读取，发现结果可能不完整，其余可读取的输入仍会继续处理。`-j` 输出 JSON 结果，不输出这些文本消息。

JSON 的 `summary.scan_error_count` 统计文件系统扫描错误，包括省略了单独详情的错误。每份报告最多保留 100 条文件系统扫描诊断记录，另加 1 条总省略摘要；单个目录仍适用原有的 20 条详情上限。超出报告预算后只累计省略数量，不再保留每条错误的路径或身份。归档任务结果独立于这项诊断预算保留。

`extract -j` 在 `tasks[].failures` 中报告归档和输入失败。`scan -j` 通过 `items[].error` 和 `items[].error_kind` 报告逻辑归档错误，不公开内部 worker 证据或恢复预览。scan 按事实稀疏输出字段：区间输入或嵌入区段显示字节范围，实际分卷布局或确认缺卷时才显示分卷字段；内部 unknown 完整度不公开，尚未解决的分卷尝试计划显示 `pending`（确认缺卷时为 `missing`）。最终保留的提取输出列于 `summary.recovered_outputs`。

`extract -j` 的批次计数集中在 `summary`。`failed_count` 统计归档处理失败，`input_error_count` 统计无效输入（如不支持的文件系统对象），`scan_error_count` 统计文件系统扫描错误。文本模式用 `[输入错误]` 标记无效输入。扫描错误详情在 `summary.scan_failures` 中。三类错误都会写入 `errors` 并使退出码非零，即使其他归档处理成功也一样。恢复输出如有 `warning_index`，可用该值从 `tasks[0].failures` 取回对应的警告，索引从 0 开始。

## extract

用法：

```powershell
sunpack.exe extract [options] <paths...>
```

`paths` 可以是一个或多个文件、目录。目录按配置扫描并生成解压任务。

参数：

| 参数 | 说明 |
| --- | --- |
| `-p PASSWORD` | 提供一个解压密码，可重复传入。 |
| `-P PASSWORD_FILE` | 从文本文件读取密码，每行一个。 |
| `-a` | 在终端交互输入密码，空行结束。 |
| `-d` | 以 Embedded 为唯一归档发现入口。首轮关闭文件系统过滤并扫描全部输入；递归轮次保留文件系统过滤、`embedded_scan.recursive_candidate_ratio` 比例筛选、递归深度和授权。被选中的文件执行完整文件扫描。 |
| `-r VALUE` | 覆盖嵌套解压轮数，接受正整数、`*` 或 `?`。 |
| `-c VALUE` | 覆盖成功后的原归档处理：`d` 删除，`r` 回收站，`k` 保留。 |
| `-o OUTPUT_DIR` | 指定输出根目录；相对路径按当前命令目录解析。 |
| `-f` | 解压后提升单一顶层目录的内容。 |
| `-nf` | 保留解压目录结构。 |

`-o` 指定后，结果落在“输出根 / 输入路径相对公共根的部分 / 归档名”下；未指定时落在归档旁边。嵌套归档在输出根内生成时，子归档仍使用自身所在位置计算输出。

`-r` 的取值：

- `1`、`2`、`3` 等正整数：固定递归轮数。
- `*`：只要每轮仍产生新的可处理嵌套归档，就持续递归。
- `?`：每轮产生新的可处理嵌套归档后询问是否继续。

示例：

```powershell
sunpack.exe extract D:\Downloads
sunpack.exe extract D:\A.7z -p 123456 -p secret
sunpack.exe extract D:\Archives -P .\passwords.txt -c r
sunpack.exe extract D:\Nested -r * -nf
sunpack.exe extract -d D:\MaybeArchive.bin
sunpack.exe extract D:\Archives -o E:\Unpacked
```

退出码：

- `0`：所有任务均完整成功。
- `1`：至少一个任务失败。
- `2`：参数、路径或配置错误。
- `3`：运行时异常。
- `4`：没有失败任务，但至少一个任务只有部分成功。

解压过程按逻辑任务展示树形作用域，载体内多段和递归归档各自拥有状态、进度和错误；重定向输出在根任务结束后按完整树输出，最终汇总保持不变。

## scan

用法：

```powershell
sunpack.exe scan [options] <paths...>
```

`scan` 复用 extract 的发现、输入规划和密码确认流程，按物理文件和逻辑段列出本次取得的格式、范围、分卷、密码及错误。普通压缩包省略范围；载体标注 `[起点, 终点)`，未知终点用 `?`，多段以树形展示。未取得的信息省略；已知加密但未找到密码时显示“密码：未在密码表中”，不重复输出密码报错，确认的密码直接显示。

分卷歧义使用现有卷位候选和布局的紧凑表示，不展开组合，状态为“等待实际解压验证”。有限密码测试不代表整包完整或整套分卷已验证。scan 不解压、不创建输出目录、不递归进入尚未解压的内容，也不验证输出、扁平化或清理源文件。

支持与 extract 相同的密码输入参数。`-v` 仅增加已有发现来源，不额外分析；`-j` 独立控制输出格式。

`-d` 跳过前置 Relations/Detection，仅通过完整文件 Embedded 扫描发现归档，并关闭本次请求的文件系统过滤；发现锚点后复用现有密码与分卷解析。目录范围由 `-R` 决定。每次 CLI 请求只按自身参数决定是否启用 deep；即使共享 runtime 正在深度监控同一输入目录，也不会影响 CLI 请求。

示例：

```powershell
sunpack.exe scan D:\Downloads
sunpack.exe scan D:\Downloads -d -j
sunpack.exe scan D:\Downloads -v
```

## watch

用法：

```powershell
sunpack.exe watch <add|remove|list|enable|disable|reload|relog|status> [options]
```

`watch add -j` 将新增、更新和拒绝的路径分别写入 `summary.added`、`summary.updated`、`summary.rejected`。`watch remove -j` 将移除的路径写入 `summary.removed`。Watch 运行时，`summary.apply` 包含 `applied` 和 `generation`，未运行时该字段为 `null`。

监控根目录保存在程序资源目录下的 `sunpack_watch_roots.txt`。格式为 `输入目录 | 输出根 | deep_detect | initial_scanned | recursive | enabled`。最后一列填 `true` 启用该目录，填 `false` 停用。

```text
C:\Downloads | | false | false | false | true
E:\Archives | E:\Output | false | false | false | true
F:\Incoming | . | true | false | true | true
G:\Incoming | | true | false | false | false
```

输出列留空时，归档会解压到归档所在文件夹；使用 `-o` 时，相对输出路径按该输入目录解析并持久化为绝对路径。输出根可以跨盘。监控输入和输出目录都必须位于支持扩展属性（EA）的 NTFS 或 ReFS 卷上。输入卷还需要有可读取的 USN Journal。每个根默认只扫描直接子文件，可用 `-R` 包含子目录。

`deep_detect` 接受 `true` 或 `false`，留空时默认为 `false`。模式绑定输入目录；多个输入目录可共用输出根，并分别采用不同模式。嵌套解压、密码重试和崩溃恢复均保留原始输入目录，按该目录的配置执行。启用 deep 时，该目录请求的全部 filesystem 扫描过滤模块失效。修改此列会触发配置重载，也可执行 `watch reload` 应用修改。

`initial_scanned` 表示是否完成首次候选扫描，留空时为 `false`。启动和运行中重载会自动扫描值为 `false` 的目录，候选入队后回写 `true`；无需等待解压成功。新增目录或修改输入路径时重置为 `false`，仅修改输出根或 deep 模式时保留。已扫描目录的停机变化继续通过 USN 恢复。仅修改扫描标记、目录顺序、注释或等价路径写法不会重启调度器。

子命令和参数：

| 子命令 | 参数 | 说明 |
| --- | --- | --- |
| `enable`, `ea` | — | 启用监控，保留后台进程。 |
| `add PATH...` | `-o DIR` | 添加监控根；只能同时添加一个路径。 |
| `add PATH...` | `-R` | 为该监控根启用递归发现。 |
| `add PATH...` | `-d` | 将各输入目录的 `deep_detect` 写为 `true`；已登记目录也会更新。 |
| `remove PATH...`, `rm PATH...` | — | 按输入目录移除监控根。 |
| `list`, `ls` | — | 列出持久化的输入目录。 |
| `reload`, `rl` | — | 重新读取配置和监控根。 |
| `relog`, `rlg` | — | 重建日志。 |
| `disable`, `da` | — | 暂停监控并保存状态，不退出后台进程或托盘。 |
| `status`, `st` | — | 显示监控当前阶段。JSON 中 `running` 表示守护进程是否运行，`enabled` 表示保存的监控开关，停机时仍有效。`phase` 表示当前阶段。 |

`enable` 恢复监控；`disable` 的暂停状态跨进程重启保存，恢复时不提交暂停期间的新变化。启用状态下的进程重启仍恢复离线变化。文件写入、移动或修改会触发活跃周期。新候选没有首次处理延迟；后续内容变化按观测到的写入间隔自适应调整静默窗口，不设固定最短或最长等待时间。文件准备好后提交处理。新分卷到达或密码来源变化会重新激活受影响任务。

`add` 的 `-o` 只能和一个输入目录一起使用。重复添加同一输入目录不会改变已有输出映射；先 `remove` 再 `add` 才能更新映射。不同监控根的输出根不能互为严格的祖先和子目录，相同输出根可以共享。

新增目录时不传 `-d`，默认不启用 deep。重复添加已登记目录时，不传该参数会保留已有模式；关闭 deep 可将第三列改为 `false` 或留空。

```powershell
sunpack.exe watch add D:\Downloads -d
sunpack.exe daemon start
```

目录对象和目录空白处的右键菜单都提供直接解压、递归解压、输入密码解压、监控、递归监控和取消监控。文件对象的两个解压入口默认启用 `-d`。

## daemon（简写 d）

```powershell
sunpack.exe daemon <start|stop|startup>
sunpack.exe daemon startup <enable|disable|status>
```

`start` 启动后台进程并恢复保存的监控启停状态；`stop` 等待后台退出，不改变监控启停状态。`start -nt` 禁用本次后台启动的托盘。`startup` 管理当前用户的登录启动项。`stop` 支持 `-j` 和 `-h`。

“监控此目录”依次执行 `watch add` 和 `daemon start`，不会覆盖已保存的暂停状态。

## password

用法：

```powershell
sunpack.exe password <show|s|add|edit|e> [options]
```

参数：

| 参数 | 说明 |
| --- | --- |
| `-j` | 以 JSON 输出密码来源汇总。 |
| `-p PASSWORD` | 提供密码，可重复传入。 |
| `-P PASSWORD_FILE` | 从文本文件读取密码，每行一个。 |
| `-a` | 在终端交互输入密码。 |

`password show` 汇总全局候选。解压时依次使用匹配目录的密码、CLI 输入、当前剪贴板、全局密码、剪贴板历史和最近成功历史，并统一去重。需要时先尝试空密码。

追加密码时可用 `-p PATH` 指定目录，重复传入可作用于多个目录。相对路径按当前工作目录解析。省略 `-p` 时保存为全局密码。`edit` 用系统默认文本编辑器打开密码文件。

示例：

```powershell
sunpack.exe password show
sunpack.exe pw add example -p .\Archives
sunpack.exe password edit
sunpack.exe password show -p 123456
sunpack.exe password show -P .\passwords.txt -j
```

## config

用法：

```powershell
sunpack.exe config <show|s|validate|v|edit|e> [-j]
```

| 子命令 | 说明 |
| --- | --- |
| `show` / `s` | 打印当前读取到的有效配置。 |
| `validate` / `v` | 校验 JSON、字段值、检测规则名和规则配置。 |
| `edit` / `e` | 用系统默认文本编辑器打开用户配置文件。 |

配置加载成功后，`config validate -j` 用 `items[0].ok` 和 `items[0].errors` 报告规则校验结果。如果配置加载失败，`items` 为空，原因写入顶层 `errors`。

参数：

| 参数 | 说明 |
| --- | --- |
| `-j` | 以 JSON 输出结果。 |

示例：

```powershell
sunpack.exe config show
sunpack.exe config validate
sunpack.exe config validate -j
```

## doctor

用法：

```powershell
sunpack.exe doctor [-j]
sunpack.exe doc [-j]
```

`doctor` 检查配置、运行时、SevenZip worker、Windows 通知及已配置的监控目录。安装版还会检查程序数据目录、Watch Broker 服务注册、当前用户的 PATH、资源管理器右键菜单和开机启动。Toast 将通知组件初始化与激活注册合并为一项，禁用通知时跳过。监控目录不存在时报告警告。命令不会启动监控、解压文件、发送通知或修改注册表。有失败项时退出码为 `1`，否则为 `0`。

## version

用法：

```powershell
sunpack.exe version
```

`version` 读取当前运行的 SunPack 可执行文件同目录下的 `VERSION.txt`，并输出 `version=` 后的版本号。打包后的程序也可直接使用 `sunpack.exe version`。

## Windows 右键菜单

在 SunPack GUI 左侧选择「右键菜单」，分别设置文件、文件夹和目录背景的菜单项。关闭某页的所有选项后，资源管理器会移除对应的 sunpack 入口。总开关保留各项选择，也可在程序目录中用以下命令切换。

```powershell
.\SunPackGUI.exe --context-menu enable
.\SunPackGUI.exe --context-menu disable
```

命令以无窗口模式执行，进程退出码为零表示成功。开发构建可用 `--app-root` 和 `--cli` 指定程序目录和启动器。

文件夹对象菜单提供“解压该目录下文件”“输入密码解压该目录下文件”，目录空白处菜单提供“解压目录下文件”“输入密码解压目录下文件”；两者还提供监控和取消监控动作。任意文件的菜单提供“解压该文件”“输入密码解压该文件”，对应命令分别相当于：

```text
extract "%1" -d -pa
extract "%1" -a -d -pa
```

输出默认落在归档旁边。

`watch add 目录 -R` 启用该根的递归发现；可选列省略时使用默认值。同一范围内的分卷可分布在不同子目录，独立根之间不组合。Watch 首轮输出直接放在该根映射的输出目录下；CLI 默认放在归档旁，分卷以锚点卷位置为准。Pipeline 输出子树由 Watch 排除，用户后来放入其中的文件也会忽略。
