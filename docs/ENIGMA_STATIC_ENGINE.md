# Enigma 静态分析

静态流程由 ExeRepair 的 Python 模块直接完成，不启动输入 EXE 或提取的 DLL。
各模式共用有界读取、格式校验和独占输出接口。

## 已实现的范围

| 能力 | 接口与条件 |
| --- | --- |
| x86/x64 可达入口追踪、计数 XOR 解码、嵌入 runtime 提取 | `inspect()`、`extract_runtime()`；未知输入不能决定分支、长度或指针 |
| 元数据 RC4/LZ、密文和明文 MD5、节 CRC32 | `inspect()`、`recover()`；必须完整消耗受校验的配置和压缩流 |
| Loader 记录和普通配置 copy 投影 | `loader_layout()`；验证记录、范围、重复项及序列化长度 |
| 普通 PE 名称/序号导入、IAT 读取、校验和 | `inspect_pe()`；同时支持 PE32 和 PE32+ |
| 原生 PE 导入表和节重排 | `pe_rebuild`；保留 RVA 和 IAT 槽，允许扩大 raw 容量 |
| 入口、节权限、导入表、TLS、重定位、x64 异常表 | `recover()`；须提供完整验证布局；所有重建步骤通过才输出 EXE |
| EVB V1/V3、压缩和非压缩文件、路径检查 | `recover()`；配置 context 可用时自动尝试，未确认时报告状态 |
| 注册 VM 入口扫描 | `scan()`、`--mode scan`；支持已提取的 RVA 映射 DLL |
| CUDA、WGPU、OpenCL、Numba CPU、有界 Python | `backend`；每个候选均交回全节验证，支持区间两端 |
| 独占创建、相邻暂存目录发布、失败清理 | `enigma_output`；拒绝覆盖、大小写冲突和文件/目录冲突 |

## 当前限制

- 自动布局只推导 `copies`，不猜测入口、TLS、重定位、机器绑定标志等消费者字段。
- 完整 EXE 重建仍需外部提供相应字段。仅节恢复时 `executable` 和 `output_executable` 为 `None`，进度中会明确提示。
- 导入恢复当前支持已验证的零密钥缓冲区；非零密钥、未解析的 API 转发桩会阻止 EXE 发布。
- VM 控制流恢复、优化和原生代码生成尚未完成。`devirtualize()` 与 `--mode devirt` 保留接口兼容，但会明确报错且不创建输出。
- 未知引导指令、特殊配置读取器、需要 VM 启动代码的映像会明确失败。提供 `machine_suffix` 后检测到机器绑定时拒绝恢复；只有 `copies` 时无法确认该标志。
- 格式校验通过不代表已验证目标程序能够启动；实际验收还需要对应资源和运行环境。

## 安装与设备选择

在项目虚拟环境内选择依赖：

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -e ".[analysis]"
.\.venv\Scripts\python -m pip install -e ".[recovery]"

# 按设备需要选择，可独立安装
.\.venv\Scripts\python -m pip install -e ".[cuda]"
.\.venv\Scripts\python -m pip install -e ".[wgpu]"
```

`analysis` 提供指令解码器；`recovery` 增加现有捕获和 CPU 加速依赖。CUDA 通过 CuPy 和所选环境中的 NVRTC、运行时头文件编译设备筛选器；WGPU 通过设备 API 编译 WGSL。驱动须由系统提供，工具不安装系统工具链。

`auto` 依次尝试 CUDA、WGPU、OpenCL、Numba CPU、有界 Python。只有后端无法运行时才尝试下一个；已完整检查的区间不会重新枚举。显式设备选择失败时不切换后端。OpenCL 前缀筛选要求压缩密文超过 128 字节；其他输入可选 CPU、CUDA 或 WGPU。传入已知 `salt` 会跳过搜索。

## API 与命令行

```python
from exerepair.api import EnigmaService

service = EnigmaService()
inspection = service.inspect("TARGET.exe")
result = service.recover("TARGET.exe", output_directory="output")
print(len(result.recovered_sections), result.output_executable)
runtime = service.extract_runtime("TARGET.exe", output="runtime.dll")
entries = service.scan("runtime.dll")
pe = service.inspect_pe("TARGET.exe")
```

未传 `output_directory` 时恢复接口只返回字节。`extract_runtime()` 未提供 `output` 时也只返回字节。runtime 输出为 RVA 映射 DLL，用于后续分析，不保证可由系统作为普通 DLL 加载。

```powershell
python -m exerepair TARGET.exe --enigma --inspect
python -m exerepair TARGET.exe --enigma -o output
python -m exerepair TARGET.exe --mode runtime -o runtime.dll
python -m exerepair runtime.dll --mode scan
python -m exerepair TARGET.exe --enigma --mod cpu --search-start 0x0 --search-count 0x100000
```

`--mod` 与 `--backend` 二选一。扫描结果写入 stdout，诊断写入 stderr。输出文件和目录必须不存在。

## 外部布局

只投影配置及尝试 EVB 的 JSON：

```json
{"copies": [[0, 32], [64, 16]]}
```

完整重建还需 `data`、`relocations`、`entry`、`tls`、`machine_suffix`、`trampoline`，以及可选 `entry_cipher`（`offset`、`bias`、`length`、`digest`）。所有偏移必须由实际读取逻辑确认，不能把示例布局用于真实输入。投影长度必须与配置序列化尾部一致。

```powershell
python -m exerepair TARGET.exe --enigma --enigma-metadata-rva 0x2040 `
  --enigma-loader runtime.dll --enigma-layout layout.json -o output
```

可以用 `service.loader_layout(loader_bytes).to_dict()` 导出已确认的投影。外部 Loader 必须与输入 PE 架构相同。

## 模块与验证

- `enigma_static.py`：可达指令解释、已知位传播、解码循环和 runtime 提取。
- `enigma_loader.py`：runtime 记录、配置投影和入口列表。
- `enigma_rebuild.py`：完整布局下的导入、TLS、重定位和异常表恢复。
- `pe_rebuild.py`：普通 PE 检查、导入表、raw 重排和校验和。
- `gpu_filter.py`：可选设备筛选及本实例持有的资源清理；批次间复用输入和流水线。

```powershell
python -B -m pytest -q -p no:cacheprovider
python -m ruff check --no-cache exerepair tests tools

# 仅在设备和对应依赖均可用时运行
$env:EXEREPAIR_TEST_GPU = "1"
python -B -m pytest tests/test_enigma_devices.py -q -p no:cacheprovider
```

设备测试显式检查搜索端点、输入复用、关闭后行为和多节完整验证；普通测试不要求 GPU。Windows 下还会与系统映像辅助函数交叉检查 PE 校验和。单元回归不能替代真实程序的启动验收。
