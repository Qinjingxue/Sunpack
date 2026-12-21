# 测试结构

Rust 和 C++ 内部测试放在各组件的 `tests/` 里。Rust 私有模块测试经由 `#[cfg(test)]` 声明接入原模块，GUI C++ 测试在 `gui/tests/`。这里的 Python 只负责通过真实进程、文件和安装脚本验证公开行为；测试不导入 SunPack 主程序或原生扩展。

- `blackbox/`：从隔离的安装目录启动真实 `sunpack.exe`、Rust 运行时和解压 worker。输入、输出、配置和状态使用各测试的临时目录。
- `integration/`：安装语言、用户数据权限和跨版本配置迁移。直接运行相应安装或 PowerShell 路径。
- `gui/`：双语模板文字及安装后 GUI 对用户数据的实际写权限。GUI 控件与显示历史的内部测试由 C++ 入口负责。
- `unit/`：右键菜单、WinGet manifest 和构建缓存等独立脚本契约。
- `real/`：独立工具生成的真实归档矩阵和 Watch 下载、重启、重试场景，使用与 `blackbox/` 相同的安装边界。见 [真实归档测试说明](real/README.md)。
- `helpers/`、`data/`：测试工具与固定兼容向量。

用粗粒度行为覆盖不同故障。新增用例需能说明：它独立发现什么故障、现有用例为何无法发现，以及覆盖是否值得运行成本。当前黑盒覆盖按故障边界分组：

| 边界 | 独立覆盖 |
| --- | --- |
| 归档发现与执行 | 同一请求处理伪装归档和嵌套载体；兼容 ENC 和压缩 TAR 的原生路径；缺卷阻止源清理；损坏归档的部分提取只保留经验证内容。 |
| 密码与选择性恢复 | 同一物理文件的不同路径不能共享未授权的作用域；多段载体只重试失败子输入，全部成功才清理；Watch 重启后沿用已完成子输入，持续 Watch 在密码表更新后恢复已提升的嵌套输入。 |
| 进程与数据一致性 | 并发启动器请求使用不同输出目录；常驻运行时看到配置与 GUI 密码写入；Watch 硬终止后清理未提交输出并重试，已取消代不能复活，恢复完成后再次重启不能重复执行；前台扫描结束后空闲 Watch 释放归档读取句柄。 |
| 安装与系统集成 | 升级保留用户数据与语言；安装修复已有和新建目录的权限，并允许真实 GUI 编辑；右键菜单传递 Unicode 路径和参数。 |

## 测试职责

| 执行边界 | 负责验证 | 主要判断依据 |
| --- | --- | --- |
| Rust 同模块测试 | 读取与格式解析、发现和卷位约束、密码证据、调度及持久化恢复 | 测试构造的逻辑字节、明确结构约束、独立解码器或预期 WAL 状态 |
| Worker CTest | COM 回调、异步写入、空间和内存压力、既定逻辑输入的解码及回退 | Worker 公开事件、回调或实际文件。CI 插桩由 `SUP7Z_DEBUG` 控制 |
| CLI 黑盒 | 文件和目录选择、发现结果、真实 Worker 交付、失败类别和清理 | CLI JSON、原始内容清单、输出与源文件 |
| 真实 Watch 黑盒 | 初扫和实时到达、写句柄、卷与密码解阻、文件世代、作用域及恢复 | 已观察事件、完成或排空后的文件树、源文件与已交付文件的身份 |
| 系统集成和 GUI | 安装器、权限、磁盘和 Broker、跨进程事件及界面投影 | Windows 实际资源、服务或 GUI 测试入口 |

基础归档及语料由独立工具或确定性输入生成。跨用例的造包、观察和断言放在 `helpers/`。外部格式夹具由 `real_archives.py` 管理，CLI、Watch 和 GUI 共用的分卷载体由 `split_carrier.py` 管理。Watch 事件由 `Package` 统一读取，调用方可以选择检查原始分组卡片或按单输入筛选。

## 测试维度矩阵

| 维度 | 代表取值 | 优先保留的交互 |
| --- | --- | --- |
| 格式与卷布局 | 单卷、连续切分、PKZIP 分盘、RAR 原生卷 | 读取视图 × 头卷、中间卷和末卷 × 选择入口 |
| 物理呈现 | 原名、伪装扩展名、有无可用卷号、前后缀载体、多个逻辑输入共享物理源 | 共享载体 × 各输入的阻塞状态 × 源清理 |
| 读取视图 | `plain`、映射深度、每卷混合视图、保留或遮蔽物理签名 | 映射偏移 × 卷位 × 正常或深度发现 |
| 结构和凭据 | 健康、缺中卷、缺尾卷、错误候选卷，明文、头加密、内容加密、弱密码证据 | 缺卷与密码归属、补齐顺序、错误候选与后续正确候选 |
| 嵌套和交付 | 深度、递归授权、Embedded 候选比例、完整或部分交付、保留或清理 | 外层健康 × 内层阻塞 × 递归授权，递归与源清理分别判断 |
| 入口与动作 | CLI 文件或目录，Watch 初扫或实时，直写或改名发布，跨根移动、同路径替换、重启或强杀 | 用明确前置状态约束动作，覆盖会改变交付行为的动作次序 |

[矩阵选择器](helpers/case_matrix.py) 接收合法候选、要覆盖的交互组、必跑案例和明确要求的高风险组合。普通静态场景按两因素覆盖，高风险交互通过指定的多因素组或必跑案例保留。明确要求的组合缺少候选时收集失败。选取优先考虑新增覆盖与执行成本，案例 ID 固定，便于复现。

### 格式和结构基准

覆盖基准来自 [Rust 签名注册](../sunpack/sunpack_runtime/src/formats/signatures.rs)与 [Worker handler 注册](../sunpack/sevenzip_bridge/src/internal/sevenzip_formats.cpp)。两边列出的 11 个物理 handler 下再按卷布局、密码证据、编解码方法、成员结构和载体位置划分。拥有合法结构但中途缺卷、缺密码、内容校验失败的场景应检查等待或失败归属，以及后续是否能继续交付。

| 输入族 | 代表结构与测试入口 |
| --- | --- |
| ZIP / ZIPX | 单卷、连续字节切分、PKZIP 分盘、ZIP64、流式 data descriptor、空归档、加密与扩展压缩方法。[格式和编解码矩阵](real/plan1_real_archives/test_plan1_archives.py) · [外部语料](real/test_external_structure_corpus.py) · [分卷生命周期](real/test_split_carrier_delivery.py) |
| 7z | 单卷、连续切分、SFX、固实与独立数据块、编码头、头加密及仅内容加密。[布局与 codec 矩阵](real/plan1_real_archives/test_plan1_archives.py) · [内容密码](real/test_7z_payload_passwords.py) |
| RAR3/4、RAR5 | 旧式编号、part 编号、原生卷、SFX、固实、头与内容加密。RAR3 与 RAR4 对应同一签名入口，RAR3 另有独立上游样本验证跨 LZ 表的低距离重复状态重置。[旧式分卷](real/test_legacy_volume_and_stream_boundaries.py) · [头卷伪装](real/test_split_head_disguises.py) · [RAR3 样本](data/rar3_lowdist_reset/README.md) |
| TAR | V7、USTAR、PAX、GNU，含无 USTAR 标志的 V7 前导载体与独立 gzip 同批交付。[格式补充矩阵](real/test_format_acceptance_matrix.py) · [外部语料](real/test_external_structure_corpus.py) |
| gzip、bzip2、XZ、Zstandard、LZ4 | 单流、拼接流、合法流头、载体前后缀、压缩 TAR。LZ4 另覆盖前置和中置可跳过帧。压缩 TAR 验证先识别外层流，再递归交付 TAR。[流矩阵](real/plan1_real_archives/test_plan1_archives.py) · [格式补充矩阵](real/test_format_acceptance_matrix.py) |
| ENC | 单文件、文件名伪装、以文件尾为逻辑边界的载体、嵌套、缺密码及官方 v4 非 AES 和级联向量。[组合输入](real/test_composed_archive_inputs.py) · [格式补充矩阵](real/test_format_acceptance_matrix.py) |

### 复杂组合与动作矩阵

- [三卷混合视图](blackbox/test_read_views.py) 将五种卷布局的视图深度、卷角色、原名或伪装名、CLI 目标、发现模式和遮罩分别建模。默认组覆盖所声明的交互，保留可暴露重复逻辑输入的 ZIP 见证。默认和补充组合计覆盖每种格式三卷深度 0 至 3 的全部组合，并保留旧全排列中的观察点。更大深度、遮罩内容和文件名按行为分区验证。
- [空 ZIP 交付](real/test_external_structure_corpus.py) 由单一外部样本覆盖呈现形式、CLI 或 Watch、压平配置。默认六行覆盖所声明的两两交互，补充组执行其余六行。外部语料测试里的三项重复空包交付归入这套场景。
- [嵌套 CLI](real/test_combined_nested_lifecycle.py) 覆盖外层卷布局、内层载体视图、叶归档密码状态和清理策略。嵌套的连续切分 7z 与 AES PKZIP 需在缺中间卷时保留已提升的头尾卷及其原始内容，补齐后交付一次并清理已使用的物理文件。
- [嵌套 Watch](real/plan7_watch_downloads/test_plan7_combined_nested_lifecycle.py) 覆盖缺中卷或尾卷、头或续卷先到、卷与密码阻塞分别在线恢复或重启、保留或清理。缺卷位置、首个实际到达的卷与卷恢复方式按三因素覆盖。 [共享头载体](real/test_composed_archive_inputs.py) 检查多个分支共用物理源时只重试阻塞分支，覆盖同尺寸和异尺寸错卷、实际缺卷和已确认尾卷中的成员损坏。

混合视图矩阵保留两类回归见证。`7z-original-200-directory-normal-mask3-plain` 等组合要求 plain 和 Apate 视图映射到同一物理卷头时只交付一次。`zip-numbered-302-directory-deep-mask0-plain` 等组合要求完整 ZIP 卷组交付成功，且与已确认卷头共用物理签名的中间视图不产生缺卷结果。

输出判断优先比较原始内容、归属、数量和交付结果。对专测命名、冲突或压平的用例比较准确路径。对直接写入最终目录的 Watch 用例，在事件、停止排空或恢复完成后做否定断言，避免把暂时未看到文件当作永久成功。加入新组合前先记录它能验证的独立故障。旧测试在同等入口、断言和复现证据已迁移后移除。

## 扩展测试和回放

标准验收默认运行选定矩阵和固定种子的 Rust 测试。需要补充矩阵时，在已有隔离 Broker 下运行两个目标，或运行 `run_acceptance_tests.ps1 -NoWait -DeepArchiveMatrix` 让验收脚本管理 Broker。GitHub Actions 手动触发 Acceptance Tests 时可勾选 `deep_archive_matrix`。补充矩阵只执行标准组之外的行。

```powershell
.\.venv\Scripts\python.exe -m pytest -q --deep-archive-matrix `
  tests/blackbox/test_read_views.py::test_split_view_matrix_preserves_public_scan_and_delivery `
  tests/real/test_external_structure_corpus.py::test_empty_archive_preserves_output_without_recursive_children
```

Rust 结构化 Fuzzing 复用测试内的差分断言。ReadView 用独立拼接的逻辑字节比较反向段、跨段、乱序、短读和 EOF。LZ4 对照 liblz4 及生成时的原始字节，变异头部、区块和截断位置。两个扩展入口默认是忽略用例，可按种子和零起点编号重放。失败消息含种子及编号。以下命令先运行完整扩展集，再举例重放指定 ReadView 输入。

```powershell
cargo test --locked --manifest-path sunpack/Cargo.toml -p sunpack-runtime --bin sunpack-runtime --profile ci -- --ignored fuzz_
$env:SUNPACK_FUZZ_SEED = '1452785886'
$env:SUNPACK_FUZZ_CASE = '123'
cargo test --locked --manifest-path sunpack/Cargo.toml -p sunpack-runtime --bin sunpack-runtime --profile ci -- --ignored --exact io::view::tests::fuzz_mapped_reads
Remove-Item Env:SUNPACK_FUZZ_SEED, Env:SUNPACK_FUZZ_CASE
```

实现变异用于验证测试可以发现指定错误。[变异入口](mutation.py) 从当前工作区复制隔离的 Cargo 源码和夹具，先验证原始测试通过，再编译并执行带单点变异的版本。只有精确测试运行且触发预期断言才记为检出。结果及编译日志写入 `.cache/mutations/`。运行时可列出可用变异、指定一个或多个，或省略 ID 运行全部。

```powershell
.\.venv\Scripts\python.exe -m tests.mutation --list
.\.venv\Scripts\python.exe -m tests.mutation mapped-no-reverse
```

评估迁移时，记录合法交互和动作转换、代表性实现变异的结果、执行阶段耗时和真实请求数。需要外部工具或服务的样本若无法运行，应在覆盖报告显式标出。

## Windows 验收入口

先使用现有开发环境构建对应 Windows 架构的原生产物。直接运行 pytest 默认使用 Python 所在架构的 `ci` 产物；其他架构或发布产物用 `SUNPACK_TEST_ARCH` 和 `SUNPACK_TEST_BUILD_PROFILE` 选择。需要 GUI 测试二进制时运行 `scripts/build_gui.ps1`。安装器用例需要 Inno Setup。

```powershell
uv sync --locked --extra dev
.\scripts\setup_windows_dev.ps1 -Arch x64 -BuildProfile ci
.\.venv\Scripts\python.exe -m pytest tests -m "not requires_watch_broker"
cargo test --manifest-path sunpack/Cargo.toml --locked --workspace --profile ci
```

`requires_watch_broker` 用例需要专用服务和管道；未配置时跳过。验收入口负责启动和清理隔离服务。运行本地 CI 或完整验收：

```powershell
.\scripts\run_ci_tests.ps1
.\run_acceptance_tests.ps1 -NoWait
```

完整验收会按需提权安装临时 Watch Broker。普通测试和 Cargo 仍以交互用户身份运行，真实满盘组保留管理员令牌，最多使用 3 个并行进程。只有选择盘符、挂载和卸载镜像时需要互斥。该组没有执行用例、发生跳过或无法读取 JUnit 报告都记为失败。本地 CI 不包含 VHD 验证。

各 pytest 会话独立管理自己的临时目录，显式指定 `--basetemp` 时沿用调用方选择。设置 `SUNPACK_GUI_TEST_BINARY` 后，验收会同时检查运行中密码库更新，以及加密分卷跨重启时的 GUI 任务状态。独立运行 `tests/gui/test_integration.py` 时还需设置 `SUNPACK_GUI_WRITER_TEST_BINARY`，指向预先构建的 Rust 测试程序，用于核对 Rust 写入与 C++ 查询。

在管理员 PowerShell 中运行 `.\.venv\Scripts\python.exe -m pytest tests/integration/test_disk_full_pause_resume.py` 可单独验证真实满盘。测试创建 32 MiB 的 NTFS 或 exFAT 镜像、64 MiB 的 FAT32 镜像，核对卷标后再写入。满盘场景只填充自建的 NTFS 虚拟盘，验证双卷独立恢复和取消后清理。exFAT 和 FAT32 用于验证 CLI 输出及目录整理不依赖 USN。镜像默认位于 `.cache/test-vhd`，可用 `SUNPACK_SPACE_TEST_VHD_DIR` 指定目录。用例结束后会卸载并删除自己的镜像。验收启动时只回收所属进程已退出的测试服务和镜像。

验收脚本可向 pytest 传入 `--diagnostics-dir` 保存各 worker 的测试进度。真实结构语料通过独立工具生成，pytest 不临时构建 Rust/C++ 工具。性能测量在 [benchmarks](../benchmarks/README.md)，不作为 pytest 的行为断言。

## 硬崩溃恢复范围

Watch 用例直接终止真实常驻进程：开始输出时挂起 worker，验证未提交输出回收、取消状态持久化，以及伪装载体内嵌加密分卷的恢复；另一现有用例在载体一段成功、另一段密码阻塞后终止进程，撤掉成功段的密码再恢复，验证已提交内容不被重复执行。恢复后再次启动也检查输出不重复。

Journal 的 Rust 测试还会启动独立 owner 子进程，并在真实 durable WAL 尚未快照、快照已发布但被锁定的旧 WAL 尚未退役、旧 WAL 已退役这三个边界由父进程强制终止。每种情况都带有新尾部记录，重开两次检查密码代、提升源凭据和输出 ownership 的恢复；它不靠正常析构收尾，也不修改生产路径加入故障注入。

Watch 的 cfg(test) 进程边界用例还会在真实 flatten 意图已持久化、根目录移到 work、叶目录已发布、输出 rebase 已提交但 work 尚未清理四个边界，由父进程强制终止 owner。恢复调用生产 recover_flattens，重复重开校验目录身份、逻辑 checkpoint、owned 排除和意图退役；未发生移动的 prepare 边界验证恢复退役意图后仍可继续执行。分卷提升用例构造真实 durable promotion 意图并移动零个、一个或全部成员，在发布提升来源收据前后硬终止；独立恢复进程调用生产 Scheduler::recover_pending，检查旧 owner 退役、原位置与已移动位置的所有成员恰好入队、数据与文件身份保持，并再次重开验证幂等。

这些 cfg(test) 用例直接构造合法持久化状态并执行生产文件操作，不是完整安装版 sunpack-runtime 的故障注入。它们不需要为生产代码添加等待或测试开关，也不证明 worker 到回调间的全部调度时序；完整 Watch 进程在快照写入进行中及 promotion/flatten 精确内部步骤的端到端硬终止仍未覆盖。Watch 黑盒测试需要 Windows 和隔离 Watch Broker，Python 语法检查不能证明恢复行为通过。
