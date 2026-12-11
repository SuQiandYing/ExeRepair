# ExeRepair

ExeRepair 是用于本地 EXE 容器检查、内容提取、载荷恢复和副本修复的工具。
提供命令行、桌面界面与 Python API。要求 Python **3.10 或更高版本**。

## 功能概览

| 功能 | 输入 | 处理方式 | 输出 |
| --- | --- | --- | --- |
| 只读检查 | EXE 文件 | 解析容器或匹配修复配置，不启动目标程序 | 格式版本、模式、区块数量和检查结果 |
| 容器提取 | V1–V7 容器、相邻的必要文件 | 解析配置、恢复主程序与指定资源区块 | 主程序副本、匹配输出名的 `.cf`/`.cf.sig` 伴随文件（若存在）、按相对位置复制的资源、失败区块信息 |
| 载荷修复 | 内置或显式 JSON 配置通过校验的 EXE | 按配置定位 VM 修改、复制 ABI 和运行兼容；复用恢复清单，已支持的内置配置可捕获 | 含 `.repair` 节的 EXE 及差异、验证、回滚文件 |
| Enigma 静态恢复 | 受支持的 x86/x64 Enigma PE | 自动追踪入口和 Loader、识别完整布局、恢复导入与启动代码、重建 PE 并提取 EVB | 重建 EXE、恢复节和 EVB 文件 |
| Enigma runtime / VM | 受保护 EXE 或已提取的 RVA 映射 runtime DLL | 独立提取、扫描入口、恢复控制流和宿主语义、优化并生成原生代码 | runtime DLL、入口 RVA、汇编列表或机器码 |
| 原生调用修复 | 通过原生调用流程输入校验的 EXE | 静态生成带字节保护检查的跳板并重新封装引擎 | 含 `.repair` 和 `.epack` 节的 EXE 及事务文件 |
| 光盘与安装目录兼容 | 精确配置或支持的 PE32 结构候选 | 保留打包节，通过配置或临时运行验证检查点 | 含 `.repair` 和 `.rstate` 节的 EXE 及事务文件 |
| 桌面操作 | 拖入或选择一个 EXE | 自动选择提取或修复流程，显示状态与日志 | 与相应应用服务一致的结果 |
| 补丁复核 | 原始副本、生成副本、差异 JSON | 重放补丁并逐字节比较 | 文件摘要与重放结果 |

工具围绕格式解析、输入校验、恢复处理、输出验证和回滚组织工作流。
修复前检查文件长度、SHA-256、结构和原始字节，处理参数由相应流程管理。
文件名不作为输入身份的判定依据。结构校验、补丁重放与实际运行分别记录。

## 安装与依赖

在项目根目录运行：

```powershell
# 安装到当前选用的 Python 环境；源码不需要自带 .venv
python -m pip install -e .
python main.py

# 需要独立开发环境时再创建 .venv
python -m venv .venv
.\.venv\Scripts\python -m pip install -e .

# 首次载荷捕获和恢复所需的可选依赖
.\.venv\Scripts\python -m pip install -e ".[recovery]"

# 开发测试与静态检查
.\.venv\Scripts\python -m pip install -e ".[dev]"

# 可选机器码回归环境
.\.venv\Scripts\python -m pip install -e ".[dev,verification]"
```

基础安装包含 `keystone-engine`，用于 Windows 兼容入口的机器码生成，
不再要求为了已恢复清单的重建而安装完整 recovery 扩展。
直接运行或双击 `main.py` 时，入口会在从系统 Python 启动的情况下优先使用
本项目已有的 `.venv`；已激活其他虚拟环境时保留当前选择。
没有项目 `.venv` 时直接使用当前 Python，基础安装同样支持生成兼容副本。
发布源码无需包含 `.venv`；依赖由 `pyproject.toml` 声明并在安装时解析。
入口不会安装依赖或改写全局 Python 环境。首次使用按上面的命令安装到所选环境。

| 依赖 / 环境 | 用途 | 何时需要 |
| --- | --- | --- |
| Windows | 桌面交互、原生 DLL、运行时捕获 | 完整产品流程 |
| Tkinter | 桌面控件 | 使用 GUI；由 Python 环境提供 |
| `tkinterdnd2` | 文件拖放 | 基础安装依赖；不可导入时视图退回普通 Tk |
| Frida、psutil | 临时进程捕获与清理 | 首次载荷恢复或通用光盘结构的运行时定位 |
| NumPy、Numba | CPU 筛选与校验 | 首次载荷恢复 |
| OpenCL 驱动 | GPU 结构筛选 | 选择 GPU 后端；驱动不由 pip 安装 |
| Enigma 静态恢复的 NumPy、Numba | CPU section salt 候选筛选；缺少时退回有界纯 Python 校验 | 未知 section salt 的 Enigma 恢复 |
| Capstone、Keystone | x86/x64 静态解码和原生生成；Keystone 也生成 Windows 兼容入口 | Keystone 属于基础依赖；Capstone 用于可选 Enigma 分析 |
| CuPy、NVRTC / WGPU | 设备筛选器编译和执行 | 选择对应可选搜索后端 |
| 内置 aPLib DLL | 引擎重压缩 | 修复流程；按 Python 位数选择 DLL |
| pytest、Ruff | 回归与静态检查 | 开发验证 |
| Unicorn | 隔离执行 x86/x64 指令与重建映像 | 可选 `verification` 测试依赖，不参与产品运行 |

只读检查、容器提取和已恢复清单重放不加载运行时捕获依赖。Enigma 静态分析由项目内 Python 模块直接处理。未知 section salt 的自动搜索顺序为 CUDA → WGPU → OpenCL → Numba CPU → 有界 Python；只在设备或依赖不可用时尝试下一后端。显式设备后端失败会报错。所有命中候选均重新验证全部恢复节。
原生调用修复不使用载荷清单、Frida 或搜索后端。
光盘检查构建器不使用压缩器。内置或外部精确配置不需启动目标；通用结构候选
在点击“修复副本”时需要 Windows 和 Frida，会运行临时 EXE 副本并复制少量相邻数据文件。
临时目录不是安全沙箱，仅处理可信且获得授权的文件。
输入边界及运行时 API 形式要求见 [光盘检查流程](docs/DISC_CHECK_REPAIR.md)。
第三方 aPLib 发行包保留完整内容，许可见 [原生依赖说明](exerepair/adapters/native/README.md)。

### Enigma 可选分析与设备依赖

先创建项目虚拟环境，再按需要选择依赖；驱动由系统提供。

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -e ".[analysis]"

# 需要对应设备时再选装
.\.venv\Scripts\python -m pip install -e ".[cuda]"
.\.venv\Scripts\python -m pip install -e ".[wgpu]"

# 按兼容设备准备当前环境内的 CUDA 组件，并校验下载摘要
.\.venv\Scripts\python tools\prepare_cuda_runtime.py
```

安装包包含项目模块、设备筛选代码和现有 aPLib 发行包。CUDA 准备按官方清单校验 SHA-256 与长度，只保存局部 NVRTC/builtins、头文件和许可。Windows 和 Linux 分别加载当前环境中的 DLL 或共享库。详细接口、布局 JSON 和支持边界见 [Enigma 静态分析](docs/ENIGMA_STATIC_ENGINE.md)。

### 安装目录兼容的范围

已验证的配置可通过 `PortableSetupProfile` 将安装目录查询改为引擎保存的
Unicode EXE 所在目录，不写入安装注册表，也不依赖启动时的当前工作目录。
启用条件是精确输入身份、调用点原字节及字符串 ABI 全部匹配，不按文件名猜测。
旧式 ANSI 注册表分派配置有不同的编码与工作目录限制，不能与此方案混用。
兼容处理不补齐资源、不处理存档，也不替代普通启动和区域模拟启动的实际验收。

### 已验证的 PE32 Enigma 1.31 配置

该配置通过完整输入 SHA-256 识别，兼容路径使用解压引擎内的谓词记录、原生 KSA/PRGA
调用和运行时调度守卫。该配置没有旧式单独的注册分支，
因此 `dialog_index` 与 `dialog_destination` 均为空；工具只退休唯一引用的谓词记录，
并把恢复后的载荷复制到新 PE 节。运行时捕获在隔离副本中完成，随后用每个载荷的 CRC32
和 SHA-256 重建修复副本。配置拒绝其他摘要、错误记录地址、错误原生寻址类型以及不匹配的
ASLR 约束。示例命令只使用相对路径：

```powershell
python -m exerepair .\game\TARGET.exe -o .\output\TARGET_crack.exe `
  --work-dir .\.exerepair\target
```

已有恢复清单时可用 `--recovery-manifest .\.exerepair\target\recovered-payloads.json`
跳过捕获和搜索；清单会在重放前重新计算每个文件的 CRC32 与 SHA-256。

### 可配置的载荷适配

可通过 `--repair-profile` 加载已验证的外部 JSON，不需要为每个输入修改工具源码。
配置统一描述 VM 表及记录修改、描述符寄存器和字段布局、复制目标寄存器、RET N
栈清理，以及独立的 Windows 目录查询回退和临时子目录。构建器支持不同 PE32 首选
基址，继续核对输入身份、原字节、PE 范围、压缩容量及补丁重放。

外部配置须配合已验证的恢复清单，不自动捕获未知输入。
适配范围、字段模板及 Python 导出接口见
[可配置的载荷修复](docs/PAYLOAD_REPAIR_PROFILES.md)。

## 快速使用

以下命令中的文件名及相对目录是示例输入，应替换为实际文件。
`TARGET.exe` 为输入，`OUTPUT.exe` 为新输出；不要将两者设置为同一个文件。

```powershell
# 只读检查
python -m exerepair --inspect TARGET.exe

# 以 EXE 所在目录为工作目录启动，不修改输入文件
python -m exerepair --run TARGET.exe

# 启动时传入参数；可重复指定 --launch-arg
python -m exerepair --run TARGET.exe --launch-arg /windowed

# 自动识别并处理；默认生成 TARGET_crack.exe
python -m exerepair TARGET.exe

# 使用自行验证的通用光盘检查配置，不修改工具的内置配置表
python -m exerepair TARGET.exe --disc-profile .\local-profile.json -o .\output\OUTPUT.exe

# 使用自行验证的载荷修复计划及恢复清单
python -m exerepair TARGET.exe --repair-profile .\repair-profile.json `
  --recovery-manifest .\cache\recovered-payloads.json -o .\output\OUTPUT.exe

# 指定独立输出和恢复缓存
python -m exerepair TARGET.exe -o .\output\OUTPUT.exe --work-dir .\cache

# 载荷配置：复用已有清单，不再捕获或搜索
python -m exerepair TARGET.exe -o .\output\OUTPUT.exe --recovery-manifest .\cache\recovered-payloads.json

# Enigma 自动入口、配置与 Loader 布局检查
python -m exerepair TARGET.exe --enigma --inspect

# 自动恢复和重建；默认整体发布到相邻 unpack 目录
python -m exerepair TARGET.exe --enigma

# 独立提取 runtime、列出注册 VM 入口
python -m exerepair TARGET.exe --mode runtime -o .\output\runtime.dll
python -m exerepair TARGET.exe --mode scan

# 从 scan 结果选择入口；默认输出汇编，.bin 输出机器码
python -m exerepair TARGET.exe --mode devirt 0x1200 -o .\output\function.asm
python -m exerepair TARGET.exe --mode devirt 0x1200 -o .\output\function.bin

# 兼容旧 API：只提供手动元数据时，恢复节和可确认的 EVB，不宣称完整重建
python -m exerepair TARGET.exe --enigma --enigma-metadata-rva 0x2040 -o .\output\sections_only

# 已知 section salt 时跳过搜索；不会把盐值打印或写入输出
python -m exerepair TARGET.exe --enigma --enigma-salt 0x12345678 -o .\output\TARGET_enigma

# 有界搜索；仅用于需要载荷恢复的配置
python -m exerepair TARGET.exe -o .\output\OUTPUT.exe --backend cpu --search-start 0x0 --search-count 0x100000

# 桌面入口
exerepair-ui
python main.py

# 查看完整参数
python -m exerepair --help
```

不提供位置参数或指定 `--gui` 时，命令行启动桌面界面。
已安装的 `exerepair` 命令与 `python -m exerepair` 使用相同参数。

### 参数说明

| 参数 | 默认值 | 含义 / 生效范围 |
| --- | --- | --- |
| `executable` | 不提供时打开 GUI | 本次处理的输入 EXE |
| `-i` / `--inspect` | 关闭 | 检查后返回，不执行提取或修复 |
| `-o` / `--output` | 输入名加 `_crack` | 容器或修复输出 EXE 路径 |
| `--gui` | 关闭 | 进入 GUI；可携带初始输入文件 |
| `--force` | 关闭 | 仅修复事务使用，允许替换不同的已存在产物 |
| `--disc-profile` | 无 | 显式加载外部光盘检查 JSON；必须与目标完整摘要和长度匹配 |
| `--repair-profile` | 无 | 显式加载外部载荷修复 JSON；校验身份、VM 修改和复制 ABI；与光盘、Enigma、运行模式互斥 |
| `--recovery-manifest` | 自动检查当前工作目录中的缓存 | 载荷修复清单；原生调用配置拒绝此选项 |
| `--enigma` | 关闭 | 进入 Enigma 静态配置/节恢复；与运行、GUI、载荷清单及强制覆盖互斥 |
| `--mode` | `unpack` | `unpack`、`runtime`、`scan`、`devirt`；指定后自动进入 Enigma 静态流程 |
| `rva` | 无 | `devirt` 必填的十六进制 VM 入口 RVA；可带 `0x` 前缀 |
| `--enigma-metadata-rva` | 自动推导 | 手动覆盖元数据位置；单独提供时保留旧版节恢复模式 |
| `--enigma-layout` | 自动推导 | Loader 布局 JSON，可提供仅 `copies` 的投影或完整重建字段 |
| `--enigma-loader` | 自动提取 | 外部已解密的 RVA 映射 Loader DLL |
| `--mod` | 自动选择 | Enigma 搜索后端 `cuda`、`wgpu`、`cpu`；与显式 `--backend` 二选一 |
| `--enigma-salt` | 自动搜索 | 已知 32 位 section salt；传入后跳过候选搜索 |
| `--work-dir` | 输出目录下 `.exerepair/<输入摘要前12位>` | 缓存、搜索游标和隔离捕获目录 |
| `--aplib-dll` | 内置匹配架构 DLL | 显式指定压缩器库；环境变量 `EXEREPAIR_APLIB_DLL` 也可提供 |
| `--backend` | `auto` | Enigma 按 CUDA、WGPU、OpenCL、CPU 选择；既有载荷修复使用 OpenCL/CPU；显式设备不自动降级 |
| `--search-start` | `0` | 搜索起点；接受十进制或 `0x` 数值 |
| `--search-count` | `2^32` | 搜索候选数；与起点共同满足 32 位范围限制 |

Enigma 支持 `--backend auto|cuda|wgpu|cpu|opencl`，后端只负责候选筛选；配置解析、全节验证和 PE 重建共用项目内代码。显式 OpenCL 仅接受适用的压缩节前缀。`scan` 的入口列表和无 `-o` 的 `devirt` 汇编写入 stdout，诊断写入 stderr。所有 Enigma 输出拒绝覆盖；目录通过相邻暂存目录完成后整体发布，失败清理暂存。自动布局只能确认投影时会明确提示仅恢复节；完整布局及所有重建校验通过后输出 EXE。

CLI 成功或只读检查成功返回 `0`；应用层识别、读取、提取或修复失败通常返回 `2`。
参数解析失败也返回 `2`。GUI 返回值由其主事件循环结束后的入口返回值决定。
外部光盘配置可随 `--gui` 指定；字段、适用边界与示例见
[光盘检查流程](docs/DISC_CHECK_REPAIR.md#外部配置)。
外部载荷配置也可随 `--gui` 指定，并使用相同的恢复清单和发布服务。

## 桌面流程

1. 拖入 EXE 或点击“选择文件”；加载任务在工作线程中执行。
2. 容器匹配后显示版本、Overlay、主程序、区块及模式，按钮为“提取”。
3. 通用结构先显示“待运行时确认”。如资源不在 EXE 所在目录，可点击
   “资源目录…”选择对应版本的资源；“恢复默认”清除该选择。
4. 点击“修复副本”启动临时验证；处理时按钮禁用。
5. 查看输出位置、失败信息和日志。检查失败时显示原因，不执行后续写入。

默认输出在源 EXE 旁，名为 `原文件名_crack.exe`；选择资源目录后默认输出
在所选目录。通过 API 显式传入输出路径时，以显式路径为准。原 EXE 不覆盖。
输出不会自动复制资源文件，运行时仍需使用与该版本匹配的资源、配置及工作目录。
界面的“副本已生成”只表示文件构建和重放通过，并不保证程序启动。
若临时副本异常退出，检查该版本的资源和配置；工具不会自动替换原文件。

## 输出、缓存与回滚

### 容器提取

生成主程序并复制指定资源区块。失败记录保存在 `ExtractionResult.failures`。
该流程不会自动生成下面的修复事务辅助文件，也没有修复事务的 `--force` 检查。
集成调用应选择独立输出位置；底层文件写入可能替换现有输出。
通过 API 的 `output_directory` 可以让主程序与资源统一写入独立目录。

### 修复事务

```text
OUTPUT.exe
OUTPUT.exe.DIFF.json
OUTPUT.exe.VERIFICATION.json
OUTPUT.exe.ROLLBACK.sh
OUTPUT.exe.baseline.exe
```

| 文件 | 作用 |
| --- | --- |
| 输出 EXE | 修复后的独立副本 |
| `DIFF.json` | 输入/输出摘要、长度及 replace/append 二进制编辑记录 |
| `VERIFICATION.json` | 文件级校验结果、使用配置、修改点及原文件状态 |
| `ROLLBACK.sh` | 接受一个目标副本，从同目录基线恢复并验证摘要 |
| `baseline.exe` | 输入文件的原始字节 |

修复服务拒绝输出指向输入及其硬链接，默认拒绝覆盖内容不同的现有产物。
发布时逐个原子写入并重读，前后检查输入 SHA-256；多文件发布不是一个文件系统级整体事务。
载荷缓存使用相对文件名，重新读取时重算 CRC32 与 SHA-256，不仅依赖清单标志。
生成报告中的 `runtime_launch_verified` 默认是 `false`，工具不会自动证明外部资源完整或目标程序可运行。
回滚脚本需要 POSIX shell、`cp`、`cmp` 以及 `sha256sum` 或 `shasum`；
目标副本参数需要按脚本要求提供绝对路径，本文不记录具体电脑目录。

## Python API

```python
from pathlib import Path
from exerepair.api import ContainerService, ExtractionOptions, RepairService
from exerepair.api import EnigmaService

containers = ContainerService()
inspection = containers.inspect("TARGET.exe")  # 只读容器检查
result = containers.extract(
    "TARGET.exe",
    ExtractionOptions(output_directory=Path("output")),
)
print(result.success, result.failed_indices)

repairs = RepairService()
profile = repairs.inspect("TARGET.exe")  # 检查输入并取得修复参数
# 针对载荷配置，可传入已校验的缓存清单
repaired = repairs.repair(
    profile.source_path,
    Path("output") / "OUTPUT.exe",
    manifest=Path("cache") / "recovered-payloads.json",
)
print(repaired.output_sha256)

# 已验证的外部载荷计划，不向内置配置表注册
repaired = repairs.repair(
    "TARGET.exe",
    Path("output") / "OUTPUT.exe",
    repair_profile=Path("repair-profile.json"),
    manifest=Path("cache") / "recovered-payloads.json",
)

# Enigma 自动引导、布局、完整 PE 和 EVB 恢复
enigma = EnigmaService()
inspection = enigma.inspect("TARGET.exe")
recovered = enigma.recover(
    inspection.source_path,
    backend="auto",
    output_directory=Path("enigma-output"),
)
print(recovered.output_executable, len(recovered.evb_files))

entries = enigma.scan("TARGET.exe")
native = enigma.devirtualize("TARGET.exe", entries[0], output="function.bin")
print(native.architecture, native.entries, native.relocations)
```

上面的容器与修复示例是两条独立用例，不表示同一个输入一定同时支持两条流程。
原生调用配置调用 `repair()` 时不要传入 `manifest`。
接口细节见 [包入口说明](exerepair/README.md) 与 [应用层说明](exerepair/application/README.md)。

## 目录与功能文档

| 目录 | 详细说明 |
| --- | --- |
| `docs` | [使用说明、设计与工作流索引](docs/README.md) |
| `exerepair` | [入口、公共 API 和兼容导出](exerepair/README.md) |
| `exerepair/application` | [加载、提取、修复发布和结果对象](exerepair/application/README.md) |
| `exerepair/domain` | [枚举、数据字段、路径策略和错误契约](exerepair/domain/README.md) |
| `exerepair/formats` | [PE、容器、Enigma 配置、section 解密、EVB、aPLib 和 BCJ](exerepair/formats/README.md) |
| `exerepair/security` | [CRC32、伪随机序列和 XOR](exerepair/security/README.md) |
| `exerepair/adapters` | [文件系统、DLL、捕获、CPU / GPU 后端](exerepair/adapters/README.md) |
| `exerepair/adapters/native` | [第三方发行包、架构选择与许可](exerepair/adapters/native/README.md) |
| `exerepair/workflows` | [配置匹配、构建器和二进制补丁重放](exerepair/workflows/README.md) |
| `exerepair/ui` | [窗口、线程、状态机与控制器](exerepair/ui/README.md) |
| `tests` | [测试分组、指令执行与验证范围](tests/README.md) |
| `tools` | [离线重放、设备基准、CUDA 准备与隔离构建](tools/README.md) |

各目录文档列出本目录模块、类字段、函数签名、作用及对应测试。

## 开发验证

```powershell
.\.venv\Scripts\python -B -m pytest -q -p no:cacheprovider
.\.venv\Scripts\python -m ruff check --no-cache exerepair tests tools
.\.venv\Scripts\python -m exerepair --help
.\.venv\Scripts\python tools\build_release.py

# 有兼容设备时，可在构建前准备局部 CUDA 组件
.\.venv\Scripts\python tools\build_release.py --cuda
```

测试包括格式边界、载荷摘要、补丁重放、原文件保护、界面控制器及后端资源生命周期。
部分机器码验证用例需要额外的 Unicorn 开发环境；具体依赖以对应测试导入为准。
指令级回归不替代实际目标程序启动、资源加载与运行回滚验收。

## 许可

项目许可见 [LICENSE](LICENSE)；第三方 aPLib 的许可保留在完整发行包内，
并通过 [NOTICE](exerepair/adapters/native/NOTICE.md) 单独说明。
