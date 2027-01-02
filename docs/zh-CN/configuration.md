# 配置指南

**简体中文** | [English](../configuration.md) | [繁體中文](../zh-TW/configuration.md) | [日本語](../ja/configuration.md) | [한국어](../ko/configuration.md)

日常设置请修改 `sunpack_config.json`。安装版从 `%ProgramData%\SunPack` 读取此文件，从安装目录读取 `sunpack_advanced_config.json`。开发版从项目根目录读取这两个文件。CLI 和 Watch 共用一套配置。即使配置文件缺失，也不会从命令的工作目录查找同名文件。

普通配置的同名值优先于高级配置，最后应用 `SUNPACK_CONFIG_OVERRIDES` 指定的显式覆盖。对象按字段合并，`filesystem.scan_filters` 按 `name` 合并，其余数组整体覆盖。常驻 CLI 和 Watch 会自动重新加载配置变更。

修改后校验并查看最终配置：

```powershell
sunpack.exe config validate
sunpack.exe config show
```

## 常用设置

| 配置项                                  | 如何设置                                                                                    |
| --------------------------------------- | ------------------------------------------------------------------------------------------- |
| `cli.language` | `zh` 简体中文、`en` 英语、`zh-TW` 繁体中文、`ja` 日语、`ko` 韩语。未知值回退到英语。 |
| `recursive_extract`                     | `"*"` 持续处理嵌套归档；正整数指定轮数；`"?"` 每轮后询问。                                  |
| `recursive_authorization.enabled`       | `true` 启用嵌套归档筛选策略；`false` 跳过该策略。                                           |
| `post_extract.archive_cleanup_mode`     | 完整成功后 `"r"` 移入回收站、`"k"` 保留、`"d"` 删除原归档。                                 |
| `post_extract.flatten_single_directory` | `true` 时提升唯一顶层输出目录中的内容。                                                     |
| `passwords.clipboard_passwords_enabled` | 默认 `true`，CLI 将当前剪贴板文本作为密码候选。                                             |
| `watch.deduplication`                   | `"file_id"` 硬链接去重；高级配置默认 `"none"` 不去重；`"hash"` 识别内容相同的逻辑归档输入。 |
| `watch.deduplication_scope`             | 默认 `"root"` 仅比较当前监控目录；`"global"` 比较全部监控目录。                             |
| `watch.clipboard_monitor_enabled`       | 默认 `true`，运行中的 Watch 保存剪贴板密码历史。                                            |
| `watch.clipboard_builtin_max_entries` | 默认保留最新 30 条剪贴板历史，设为 `0` 不限制条数。 |
| `passwords.recent_success_enabled` | 默认开启。关闭后停止记录成功密码，已有历史仍可使用。 |
| `passwords.recent_success_max_entries` | 默认保留最近 30 条成功密码，设为 `0` 不限制条数。 |
| `watch.toast_report_retention_days` | Watch 失败报告默认保留 7 天，设为 `0` 不按时间清理。 |
| `watch.event_log_retention_days` | CLI 与 Watch 共用的任务历史和事件默认保留 7 天，设为 `0` 不按时间清理。 |
| `extraction.content_requirement`        | `"complete"` 要求完整结果；`"allow_partial"` 接受部分恢复结果。                             |

例如，在主配置中加入以下字段，可保留原归档并扫描子目录：

```json
{
  "post_extract": { "archive_cleanup_mode": "k" }
}
```

CLI 的 `-r`、`-c` 和 `-o` 等参数可为单次命令指定解压行为，详见 [CLI 参数说明](cli_parameters.md)。

目录发现默认只扫描当前层。`scan`、`extract` 使用 `-R` 发现子目录，嵌套解压由 `-r` 控制。升级会重置托管运行数据，并按需转换旧扫描过滤字段。迁移保留的数据见下文。

## 解压结果与部分成功

worker 完成解码、输出写入和关闭后的最终结果决定解压是否成功。有效空归档和仅含目录的归档也可以完整成功。容器结构告警本身不会触发源文件二次遍历、输出 CRC 复核或 LZ4 计划与回执对账。成功针对交给 worker 的逻辑输入及其处理的成员，不证明损坏的容器已暴露全部原始成员。

`sunpack_config.json` 中的 `extraction.content_requirement` 控制部分接受，默认 `"complete"`。`"allow_partial"` 只在损坏或缺卷结果中，worker 的最终报告明确记录至少一个已完成文件时接受部分结果，零字节文件也计入。仅写出字节、尚未完成的成员和未报告的文件均不算完成；密码、进程和输出 I/O 故障仍为失败。部分接受保留解压输出，不会修复或独立验证坏文件。

在 `"complete"` 下，CLI、Watch 和嵌套解压按段清理失败输出，保留同一载体中成功段的目录。只有全部段完整成功后才允许清理共享源文件。

Watch 会保留边界明确、已完整解压的段记录。若配置为保留源文件，即使全部段都成功，记录也会随源文件保留。源文件增长后，只有 USN 日志确认纯追加、段范围和输出目录身份仍匹配时，才复用已交付的段。单段变为多段时，原目录留在原位，新段放入载体目录。源文件删除或移出监控范围后，Watch 会清除对应记录。单独更改 `content_requirement` 不触发重扫，后续文件变化或手动重试会使用新策略。

verification 框架、方法配置、完整度阈值和质量评分已移除，安装升级会删除旧 `verification` 配置段。GUI 保留部分成功设置，普通配置的值优先于旧高级配置中的同名字段。

## 扫描过滤

将 `filesystem.scan_filters_enabled` 设为 `false` 可关闭全部扫描过滤器。只修改一个过滤器时，在 `filesystem.scan_filters` 中按 `name` 添加条目：

```json
{
  "filesystem": {
    "scan_filters": [{ "name": "size_range", "enabled": false }]
  }
}
```

可用过滤器包括 `blacklist`（黑名单）、`whitelist`（白名单）、`size_range` 和 `mtime_range`。在 `sunpack_config.json` 中修改其字段；随程序提供的 `sunpack_advanced_config.json` 可作为格式示例。按扩展名过滤可能漏掉伪装扩展名的归档。

黑白名单提供 `paths`（路径）、`files`（文件名）、`extensions`（扩展名）和 `full_names`（文件名+扩展名）。四个列表均使用对象记录，例如：

```json
{
  "name": "blacklist",
  "enabled": true,
  "paths": [{ "value": ".git", "regex": false }],
  "files": [{ "value": "报告*", "regex": false }],
  "extensions": [{ "value": "zip", "regex": false }],
  "full_names": [
    { "value": "报告[最终版]+.zip", "regex": false },
    { "value": "\\.(?:tmp|log|bak)\\z", "regex": true }
  ]
}
```

每项独立设置 `regex`：关闭时仅 `*` 和 `?` 是通配符，分别匹配任意数量字符和一个 Unicode 字符，其余符号按字面匹配；普通项完整匹配所选内容。路径通配符不跨 `/`，连续星号也不表示递归。开启时使用 Rust regex 完整支持的语法（不含前后查找、反向引用），在所选内容中搜索。四个字段的普通项和正则项统一默认区分大小写，直接匹配 Unicode 文本；正则内联标志保留其标准语义。

文件名按最后一个点号分割：`bundle.part01.rar.jpg` 的文件名是 `bundle.part01.rar`，扩展名是 `jpg`，文件名+扩展名是完整的 `bundle.part01.rar.jpg`。扩展名规则不带前导点号。没有点号时文件名保持完整，扩展名不存在，不参与扩展名匹配；末尾点号表示空扩展名；`.zip` 的文件名为空、扩展名为 `zip`。三个名称列表只作用于文件。压缩包仍按内容识别，伪装扩展名和分卷的识别链路不变。

`paths` 只匹配目录，处理文件时会先去掉最后的文件名；匹配文件名请使用 `files`、`extensions` 或 `full_names`。普通路径单独名称匹配任意层级的目录组件，含 `/` 或 `\` 的路径相对扫描根目录。正则路径搜索统一使用 `/` 分隔的目录相对路径，表达式本身不会被改写。目录命中后包含子树；例如 `\Adownloads\z` 选择根目录下的 downloads 目录及其后代。根目录本身不被剪枝。正则未锚定时也可能匹配更深的目录，白名单会保留可能到达匹配项的父目录。同一列表使用 OR，黑名单任一字段命中即排除，白名单各非空字段同时满足；空列表不限制。

GUI 输入框旁的“使用正则表达式”复选框设置当前记录，默认关闭；点击 Tag 编辑已有记录，蓝色 Tag 表示正则。输入后按 Enter 提交，校验失败保留草稿并保持磁盘配置不变。GUI 中正则输入一个反斜杠即可，JSON 转义由保存流程处理。

安装器转换已发布的 v1.3.0–v1.3.4 过滤格式，保留 v1.3.5 的现代格式；不保证兼容未打 Tag 的开发版格式。旧完整文件名进入 `full_names`，旧扩展名进入 `extensions`，白名单二者仍在同一个模块内同时满足。目录剪枝和黑名单都启用时合并规则；只有一个启用时仅保留启用方规则，丢弃未启用方，避免静默启用旧规则；两者都关闭时合并保留规则，并保持黑名单关闭。旧路径 Glob 保留按路径组件边界匹配的范围，必要时转为正则记录。旧白名单的两组路径规则直接合并为一个 OR 列表，不再保留独立 AND 条件。运行时仅使用当前模型。

大小上下限为 0 至 18446744073709551615 的整数字节，两端包含；上下限相等表示精确匹配该大小。时间使用 `YYYY-MM-DDTHH:mmZ` 格式的 UTC 分钟字符串，起止时刻均包含在内，秒和小数秒均为零。两者相同时只匹配该时刻。`null` 表示该侧无限制；覆盖默认配置时请显式填写两个边界。例如：

```json
{
  "filesystem": {
    "scan_filters": [
      {
        "name": "size_range",
        "enabled": true,
        "min_bytes": 1,
        "max_bytes": null
      },
      {
        "name": "mtime_range",
        "enabled": true,
        "start_utc": "2024-01-01T00:00Z",
        "end_utc": "2026-12-31T23:59Z"
      }
    ]
  }
}
```

GUI 按 Windows 本地时区编辑时间，保存时转成 UTC。大小单位支持小数并精确取整到字节。不接受比较表达式、历史别名字段、秒或小数秒时间戳，也不提供运行时配置迁移。

## Watch 与密码

监控目录保存在 `sunpack_watch_roots.txt`，通过 GUI 或 `watch add/remove` 管理；监控启停通过 GUI 或 `watch enable/disable` 控制。已移除无效的 `watch.enabled`、`watch.roots`、`watch.max_folders` 和 `performance.worker.priority_aging_quantum`。

监控输入和输出目录都必须位于支持扩展属性（EA）的 NTFS 或 ReFS 卷上，只有监控输入目录需要访问 USN 日志。启动、重载配置或卷重新接入时，如果确认任一目录使用其他文件系统或所在卷不支持 EA，SunPack 会移除对应的已启用规则。暂时离线、权限不足或 USN 日志访问失败不会导致规则被移除。

Windows 错误窗口按 `cli.language` 列出已移除的规则和文件系统，箭头从输入目录指向不受支持的输出目录。其余目录继续监控，无需等待弹窗关闭。列表为空时，服务会等待添加新规则。移除规则不会删除目录或文件。

分析只识别当前层格式。GZIP、BZIP2、XZ、Zstandard、LZ4 先解开外层流，产出的 TAR 再由正常递归流程识别和解压；不提前识别复合格式。原 `tar_*` 分析模块及全部 `max_probe_bytes` 配置已删除。普通 TAR 分析仅从偏移 0 开始，其他位置的 TAR 候选只来自统一的 embedded 扫描器。`watch.event_log_retention_days` 控制 CLI 与监控共用的任务历史和事件保留天数。

使用 `sunpack.exe watch add C:\Downloads` 添加监控目录，附加 `-o E:\Output` 可指定输出目录；留空时解压到各归档所在文件夹。`watch list` 可查看目录。加 `-R` 可递归监控子目录，每个监控根独立保存该标志。

## 自动运行参数

归档发现一次生成执行计划。旧 Direct-file 二次规划、流报告缓存及 `analysis.modules` 开关已删除。Deep 在每个解压轮次通过完整文件 Embedded 扫描发现归档，普通模式保留快速发现链路；两者复用现有密码与分卷解析。共享分析缓存仍为 64 MiB，worker 单任务缓冲预算仍为 32 MiB，独立读取保留既有缓存同步和资源生命周期保护。已删除的 `input_planning`、`analysis.shared_cache_mb`、`analysis.max_concurrent_reads` 和 `performance.worker.job_buffer_budget_bytes` 参数仍不保留运行时兼容路径。

SunPack 自动调整 worker 和 Rust 线程池的并发度，队列上限为 4096 个任务。内存预留为 128 MiB 加上每个名义 CPU 配额 16 MiB。每个卷默认使用 4 个写入线程。磁盘空间不足时自动暂停，空间恢复后继续。

Watch 未运行时，CLI 进程默认空闲 15 秒后退出。`performance.persistent_server_idle_seconds` 可设为秒数，`0` 表示工作结束后立即退出，`null` 表示保持常驻。缺失或格式错误时恢复默认值。`watch.runtime_cache_cleanup_idle_seconds` 控制 CLI 和 Watch 的空闲缓存清理，默认 10 秒。秒数使用不带引号的 JSON 数字。

两个剪贴板开关和历史上限已复制到普通配置，高级模板中也保留。这两个开关独立：关闭当前剪贴板密码使用不等于关闭 Watch 历史采集；两者都关闭也不会删除已保存历史。历史以明文保存在 `builtin_passwords.json`。

运行时按需读取已有的失败记录，用固定缓冲区将报告流式写入磁盘。写入期间不持有通知状态锁，取消时会等待写入退出并清理未完成文件。遍历栈占用随嵌套深度增加。`watch.toast_report_retention_days` 为正数时，写入新报告会清理超过保留天数的报告和遗留临时文件。设为 `0` 时跳过目录扫描。

状态固定放在可写数据目录下的 `.sunpack_watch`，安装版即 `%ProgramData%\SunPack\.sunpack_watch`，CLI、Watch、GUI 共用。不再提供状态目录配置或运行时切换机制。

升级只由安装器和 `scripts/upgrade_config.ps1` 处理。已安装版本的数字基础版本从 1.2.6 起，保留普通设置、`sunpack_watch_roots.txt` 和 `builtin_passwords.json`。升级为旧目录和密码补上启用状态，并保留 `initial_scanned`。安装器将密码列表和两类密码历史分别压缩为一行，保留内容、顺序和密码作用域。以新普通模板确定配置字段：已有值（包括 `false`、`0`、空值和 `null`）保留，新增字段补默认值，废弃字段移除。过滤模块按名称匹配，不恢复用户省略的模块；旧过滤字段及从高级提升到普通的设置只在升级边界转换。纯高级字段及未知扩展不保留，高级配置直接换成新模板。暂停时会在 `sunpack_watch_roots.txt` 旁创建空文件 `sunpack_watch.paused`，恢复时删除。升级保留这个文件，只重启原本在运行的守护进程。仅存于旧任务日志中的暂停状态不迁移。

低于 1.2.6 的版本按全新安装清理，包括根目录、密码及普通设置。已知版本升级均清除其他托管数据，包括恢复任务、目录索引、任务和事件历史、缓存及失败报告；自定义 Watch 状态目录仅删除已知 SunPack 记录。兼容根目录保留初扫标记，清理运行状态不会要求重新初扫。已有数据却无法识别或缺少安装版本时，停止升级且不改数据；空数据目录视为新安装。损坏配置或不安全路径也会在替换程序前停止准备。

`builtin_passwords.json` 中的 `clipboard_history` 和 `recent_success_history` 是明文字符串数组，都提供全局候选。CLI 和 Watch 在带密码的归档成功解压后记录密码，构建尝试列表时统一去重。密码列表中的记录必须带布尔字段 `enabled`，停用的记录保留在文件中。在 `passwords` 中填写 `value`，可用 `scopes` 指定一个或多个绝对目录，对其子目录也生效；省略 `scopes` 即全局生效。运行时来源包括显式输入（`-p`、`-P` 或密码提示框）与当前剪贴板。

`recent_success_history` 是必填字段，升级时安装器会为缺少该字段的密码文件补上空数组。

```json
{
  "passwords": [
    { "value": "全局密码", "enabled": true },
    { "value": "目录密码", "enabled": true, "scopes": ["D:/Downloads", "E:/Archives"] }
  ],
  "clipboard_history": [],
  "recent_success_history": []
}
```

## 监控去重

在配置或 GUI 中将 `watch.deduplication` 设为 `none`、`file_id` 或 `hash`。随程序提供的普通配置默认启用硬链接去重，高级配置和未配置时的后备默认值仍为 `none`，普通配置优先于高级配置。仅已确认是归档且逻辑布局确定的输入进入索引，普通文件和不确定的分卷组合不参与。逻辑输入包含有序分卷成员和载体区间，不比较解压后的内容，也不影响 CLI 解压。

`file_id` 比较底层文件身份；`hash` 先筛选大小，再以流式 XXH3-128 比较内容。Hash 相等是概率性判断，不是密码学保证。即使原输入挂起或失败，新重复输入也会跳过，但不会记为解压成功或清理源文件，原输入仍可正常重试。GUI 将跳过记录归入成功分类，以绿色“去重跳过”标识展示，不代表解压成功。索引仅在输入文件仍存在于监控范围内时有效。

每次切换模式都会清除旧内存索引及持久化去重索引。`none` 到此结束；`file_id` 扫描已确认输入并重建，`hash` 还会读取其内容计算摘要。重建不执行解压或源清理。未切换模式的进程重启会校验并复用独立持久化索引，不重新计算全部 Hash。

`watch.deduplication_scope` 在普通和高级配置中均默认为 `root`。设为 `global` 后可跨监控目录比较：Hash 去重可识别跨目录、跨卷的相同逻辑输入内容；硬链接去重比较卷标识和 File ID，不会将不同卷上的相同 File ID 当成同一个文件。嵌套监控根覆盖的同一路径仍是一个输入，不会与自身重复。切换范围和切换模式一样，清除并重建去重索引；未启用去重时不建立索引。
