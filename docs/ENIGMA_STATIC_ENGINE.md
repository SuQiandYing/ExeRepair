# Enigma 静态分析

ExeRepair 直接分析输入字节，提供 x86/x64 引导识别、配置恢复、runtime 提取、VM 入口扫描、反编译和 PE 重建。静态模式不启动输入 EXE 或提取的 DLL。

## 功能与输入

| 能力 | 接口和处理条件 |
| --- | --- |
| x86/x64 引导识别 | `inspect()` 跟踪可达指令、计数 XOR 和 LZ 解码，自动定位元数据及嵌入 Loader；保留 PE32 旧式引导解析 |
| Loader 布局识别 | `loader_layout()` 解析记录、原生扩展和字段消费者，推导配置投影及受支持的完整布局，并校验序列化长度 |
| 配置与节恢复 | RC4、IDEA、密文/明文 MD5、节 CRC32、LZ 及分支逆变换；支持已知 salt 和有界搜索 |
| runtime 提取 | `extract_runtime()` 输出 RVA 映射 DLL；x86/x64 共用独立 CLI 模式 |
| VM 入口扫描 | `scan()` 从验证过的序列化流列出注册入口 RVA，支持受保护 EXE 和已提取 runtime |
| VM 反编译 | `devirtualize()` 恢复控制流、宿主读写、内部调用、continuation、寄存器和标志语义，优化后生成汇编列表或机器码 |
| 导入恢复 | x86/x64 名称、序号、IAT 槽、间接操作数及注册的 API 转发桩；验证缓冲区密钥、名称密钥和空终止项 |
| 完整 PE 重建 | 保留宿主 RVA，重排和扩容 Raw 数据，恢复入口、节权限、导入、TLS、重定位、x64 异常表及校验和 |
| VM 启动恢复 | PE32 编译注册 VM 函数并链接原生入口；PE32+ 验证宿主调用、栈调整及尾跳转，原位恢复启动桥并保留宿主异常记录 |
| EVB 提取 | 自动 Loader context 下恢复 V1/V3、压缩/非压缩文件，校验路径；未确认容器时报告状态 |
| 搜索后端 | CUDA → WGPU → OpenCL → Numba 多线程 CPU → 有界 Python；每个命中均重新校验全部节 |
| 输出发布 | 文件独占创建，目录在相邻暂存目录写完后整体发布；拒绝覆盖和路径冲突，失败清理暂存 |

VM 分析保留宿主地址与私有分析地址的区别。只有重建后仍稳定的 PE 头字段会被折叠，入口、节数量、映像尺寸和导入目录继续在运行时读取。逃逸的字节码指针共用存储，保留地址差和别名；其他 Loader 数据地址链接到输出内的数据副本，随代码生成地址重定位，删除原 runtime 节后也不留下相应悬空指针。

## 安装与设备准备

在项目环境中安装：

```powershell
python -m venv ..\exerepair-build\python
..\exerepair-build\python\Scripts\python -m pip install -e ".[analysis]"

# 按设备和用途选装
..\exerepair-build\python\Scripts\python -m pip install -e ".[recovery,cuda,wgpu]"

# 有兼容设备时，下载并准备当前环境内的 CUDA 编译组件
..\exerepair-build\python\Scripts\exerepair-cuda
# 源码目录也可使用
..\exerepair-build\python\Scripts\python tools\prepare_cuda_runtime.py
```

`analysis` 包含 Capstone 和 Keystone；`recovery` 增加捕获与 CPU 加速依赖。CUDA 筛选通过 CuPy/NVRTC 编译，WGPU 通过设备 API 编译 WGSL。驱动由系统提供。

CUDA 准备按设备、驱动及编译器 ABI 选择兼容版本，从官方清单下载并校验 SHA-256 与长度，只保留 NVRTC/builtins、头文件和许可。默认位置在当前虚拟环境的 `exerepair-runtime/cuda`；未使用虚拟环境时位于当前目录的 `.exerepair/cuda`。`--output` 可指定局部准备目录，`--release` 可固定兼容版本，`--refresh` 重新检查版本。

设置 `EXEREPAIR_CUDA_RUNTIME` 可指定已准备的版本目录或其父目录。使用前重新校验组件摘要，Windows 使用局部 DLL 搜索目录，Linux 通过绝对路径预加载局部共享库。准备步骤不安装驱动或系统工具链；归档保存在准备目录的 `archives/`，复用运行组件时可清理归档缓存。

`auto` 仅在后端不可用时尝试下一个，完成检查的区间不会重新搜索。显式设备失败时报错。OpenCL 前缀筛选要求压缩密文超过 128 字节；其他输入可用 CPU、CUDA 或 WGPU。已知 salt 跳过搜索，但仍进行全部节校验。

## API 和命令行

```python
from exerepair.api import EnigmaService

service = EnigmaService()
inspection = service.inspect("TARGET.exe")
result = service.recover("TARGET.exe", output_directory="output")
print(len(result.recovered_sections), result.output_executable)

runtime = service.extract_runtime("TARGET.exe", output="runtime.dll")
entries = service.scan("runtime.dll")
native = service.devirtualize("runtime.dll", entries[0], output="function.bin")
print(native.architecture, native.rva, native.entries, native.relocations)
pe = service.inspect_pe("TARGET.exe")
```

未传输出路径时 API 返回内存中的字节和结果。runtime 文件是 RVA 映射 DLL，供后续分析使用。`EnigmaNativeCode` 包含代码基址、入口、机器码、汇编列表、重定位 RVA 和恢复块数量；将机器码装入其他映像或移动基址时应使用这些链接信息。

```powershell
python -m exerepair TARGET.exe --enigma --inspect
python -m exerepair TARGET.exe --mode unpack -o output
python -m exerepair TARGET.exe --mode runtime -o runtime.dll
python -m exerepair runtime.dll --mode scan
python -m exerepair runtime.dll --mode devirt 0x1200 -o function.asm
python -m exerepair TARGET.exe --mode devirt 0x1200 -o function.bin
python -m exerepair TARGET.exe --enigma --mod cpu --search-start 0 --search-count 0x100000
```

`devirt` 的 RVA 为十六进制，必须出现在 `scan` 结果中；示例的 `0x1200` 应替换为实际入口。输出扩展名 `.bin` 选择机器码，其他扩展名选择汇编列表，未传 `-o` 时汇编写入 stdout。扫描结果也写入 stdout，诊断写入 stderr。`--mod` 与 `--backend` 二选一。输出文件和目录必须不存在。

## 外部布局与兼容接口

自动解析受支持的完整布局；只能确认投影时返回 `copies`，服务会恢复节和可确认的 EVB，并明确提示未重建 EXE。未知消费者可通过 `--enigma-layout` 或 API 的 `layout` 提供已经核实的布局。

```json
{"copies": [[0, 32], [64, 16]]}
```

这个示例只描述投影。完整重建还需 `data`、`relocations`、`entry`、`tls`、`machine_suffix`、`trampoline`。可选 `entry_cipher` 包含 `offset`、`bias`、`length`、`digest`；可选 `imports` 包含 `descriptor`、`name_key`、`flag_size`、`license_key`。所有偏移须来自实际消费者，不能把示例直接用于真实输入。配置尾部的序列化长度必须与投影一致。

```powershell
python -m exerepair TARGET.exe --enigma --enigma-metadata-rva 0x2040 `
  --enigma-loader runtime.dll --enigma-layout layout.json -o output
```

`service.loader_layout(loader_bytes).to_dict()` 可导出识别结果。外部 Loader 必须与宿主架构一致。仅提供 `metadata_rva` 保留旧版节恢复接口；无需完整重建时，可传入只含投影的 `layout`。

## 处理边界

- 无法证明引导分支、配置布局、导入密钥或 VM 语义时返回具体格式错误；分析有墙钟预算，可通过 `EXEREPAIR_VM_TIMEOUT_SECONDS` 设置 1–3600 秒。
- 检测到机器绑定的节密钥后缀时明确拒绝恢复；仅有投影且缺少字段信息时无法确认此标志。
- PE32+ 完整重建验证受支持的启动桥和宿主异常表；独立 VM 反编译可以分析其他注册函数，但不会替它们臆造异常展开记录。
- 重建步骤全部通过后才发布 EXE、恢复节和 EVB。静态与指令级验收仍需结合实际程序资源和运行环境进行启动检查。

## 模块和验证

| 模块 | 职责 |
| --- | --- |
| `enigma_static` / `enigma_loader` | 引导、runtime 记录和扫描 |
| `enigma_layout` | token、原生扩展和配置字段识别 |
| `enigma_cpu` / `enigma_expr` | 共用指令语义、位表达式、已知位及分支事实 |
| `enigma_vm` / `enigma_codegen` | VM 图恢复、优化、宿主语义和原生生成 |
| `enigma_rebuild` / `pe_rebuild` | 完整恢复链、PE 导入表、TLS、异常表、节重排和校验和 |
| `gpu_filter` / `cuda_runtime` | 设备筛选、局部组件准备和资源生命周期 |

```powershell
..\exerepair-build\python\Scripts\python -B -m pytest -q -p no:cacheprovider
..\exerepair-build\python\Scripts\python -m ruff check --no-cache exerepair tests tools

# 设备和可选依赖均可用时启用实机设备验收
$env:EXEREPAIR_TEST_GPU = "1"
..\exerepair-build\python\Scripts\python -B -m pytest tests/test_enigma_devices.py -q -p no:cacheprovider

# 隔离构建源码包及 wheel；可选阶段按设备准备 CUDA
..\exerepair-build\python\Scripts\python tools\build_release.py --cuda
```

验收覆盖寄存器、标志、栈、宿主内存、控制流、数据别名、重定位、完整 PE 重建及自动 Loader context 下的 EVB 发布。机器码在独立验证进程内执行，产品静态流程不使用辅助可执行程序。Windows 校验和还与系统映像辅助函数交叉检查。
