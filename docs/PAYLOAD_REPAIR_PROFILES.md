# 可配置的载荷修复与 Windows 兼容

载荷构建器通过配置描述输入身份、VM 修改、复制调用约定和 Windows 兼容选项。
新增已验证的输入可以使用外部 JSON，无需在工具源码中增加按文件名或产品名判断的分支。
同一构建器处理内置与外部配置；每份配置仍绑定当前输入的完整摘要、长度和原始字节。

## 使用方式

需要 Python 3.10 或更高版本。以下命令从包含 `main.py` 的项目根目录执行，
由该入口加载项目本地依赖；依赖准备方式见[项目说明](../README.md#源码运行与依赖)。

```powershell
# 只读检查输入身份、配置字段和 PE
python main.py TARGET.exe --inspect --repair-profile .\repair-profile.json

# 已恢复清单与配置分别提供；输出使用独立文件
python main.py TARGET.exe --repair-profile .\repair-profile.json `
  --recovery-manifest .\cache\recovered-payloads.json -o .\output\OUTPUT.exe

# 同一配置和清单传给桌面控制器
python main.py --gui --repair-profile .\repair-profile.json `
  --recovery-manifest .\cache\recovered-payloads.json
```

`--repair-profile` 与 `--disc-profile`、`--enigma` / `--mode`、`--run` 互斥。
Windows 兼容入口生成使用基础依赖 `keystone-engine`。源码开发可将环境放在项目之外，
在所选环境执行 `python -m pip install -e .` 后使用 `python -m exerepair`。

未显式指定配置时，工具按源 EXE 的内容 SHA-256 查找：

```text
游戏目录/
  TARGET.exe
  .exerepair/
    <完整输入 SHA-256 的前12位>/
      repair-profile.json
      recovered-payloads.json
      payload-00.bin
      ...
```

发现路径后仍校验完整 SHA-256 和大小；错误配置会明确报错，不回退到结构猜测。
EXE 改名不影响匹配。自定义输出目录仍默认复用源目录的缓存；`--work-dir` 可以另选清单目录。
桌面界面的“修复配置…”和“恢复清单…”与 CLI 使用同一套加载与校验逻辑。
外部配置不注册到 `PROFILES`，不回退到容器提取，也不启动未知输入的捕获流程。
修复须提供已验证的恢复清单，或在 `--work-dir` 的对应缓存中已有
`recovered-payloads.json`。清单中的每个载荷都会重新读取并验证 CRC32 与 SHA-256。
只读检查不证明 VM 修改、回封或最终程序运行成功；这些验证在后续阶段执行。
这一机制支持新增配置，不代表未知游戏无需分析就能首次恢复载荷。

## 配置字段

格式为 `exerepair.repair-profile.v1`。文件采用 UTF-8，可带 BOM，最大 1 MiB。
加载器拒绝未知字段、重复 JSON 字段、布尔值充当整数、无效摘要和越界范围。
所有数值字段使用 32 位无符号整数，或 `"0x"` 开头的十六进制字符串。
字节字段使用连续、偶数位、非空的十六进制字符串。

| 字段 | 必填 | 含义 |
| --- | --- | --- |
| `format`、`name` | 是 | 格式版本及配置名称；名称不参与构建分流 |
| `baseline_sha256`、`baseline_size` | 是 | 完整原始输入的 SHA-256 与字节长度 |
| `engine_sha256` | 是 | 提取出的引擎在 BCJ 解码前的完整 SHA-256 |
| `engine_base_delta` | 是 | 运行时引擎基址相对主映像基址的偏移 |
| `vm_table_offset`、`vm_table_count` | 是 | BCJ 解码后引擎中的 VM 表偏移及项数；项数为 1～1048576 |
| `ksa_index`、`prga_index` | 是 | 两个不同的 VM 原生调用索引，须位于表内 |
| `ksa_operand`、`prga_operand` | 是 | 两个调用记录在 `+28` 处的原始目标 DWORD |
| `payloads` | 是 | 按构建顺序排列的 1～64 个载荷规格 |
| `gate` | 是 | 明确修改模式及可选分支配置 |
| `engine_edits` | 否 | 最多 256 个等长、原字节受保护的引擎修改 |
| `native_call_target_type` | 否 | 设置时校验原生调用记录在 `+12` 处的寻址类型 |
| `allow_dynamic_base` | 否 | 默认 `false`；当前输入的 ASLR 兼容已经验证时才能启用 |
| `copy_abi` | 否 | 复制调用的寄存器、描述符偏移和返回栈清理参数 |
| `windows_compat` | 否 | 可独立启用的目录查询回退、临时子目录与 DPI 感知；省略或 `null` 时不启用 |

每个 `payloads` 对象须包含 `source_rva`、`source_offset`、`size`、`flags`、
`crc32`、`clear_sha256`。源 RVA 不得重复；源文件范围、对应节、完整恢复长度、
CRC32 与 SHA-256 都要匹配。配置和清单不包含恢复过程中使用的激活分量。

## VM 修改定位

`gate.mode` 有两种形式：

| 模式 | 约束 |
| --- | --- |
| `explicit` | 保留原谓词；必须提供非空 `engine_edits`，不能混入谓词替换字段 |
| `replace_predicate` | 提供完整的 `predicate_index`、`true_index`、`predicate_record_offset`、`true_record_offset`、`predicate_return_operand`；构建器继续匹配现有 CALL / MOV AL,1 记录形态和唯一引用 |

两种模式均可提供 `dialog_index`、`dialog_destination`，两者须一起设置或一起为空。
配置该分支时仍校验既有 JZ opcode 和目标索引；没有该分支的输入省略两项即可。
`replace_predicate` 保留现有记录格式要求，其他谓词形态应使用有证据的明确修改。

每条 `engine_edits` 包含 `anchor`、`location`、`expected`、`replacement`、
`symbol`，可选 `displacement` 默认为零。原字节和替换字节必须等长，最多各 4096 字节。

| `anchor` | `location` 的解释 | 约束 |
| --- | --- | --- |
| `engine` | BCJ 解码后引擎的绝对字节偏移 | 加上 `displacement` 后须在引擎内 |
| `vm_record` | VM 表索引 | 从原表读取记录位置，再加 `displacement`；修改须位于该 72 字节记录内 |
| `vm_table` | VM 表索引 | 直接修改该表项的 4 字节 DWORD；`displacement` 必须为零 |

这些位置均不属于原 EXE 的文件偏移。VM 记录移动时，`vm_record` 按表定位；
输入摘要、引擎摘要和原字节仍须重新确认。所有修改都以原引擎为依据解析和检查，
包括 KSA / PRGA 目标修改；任何重叠会停止构建，不依赖修改顺序覆盖其他结果。

## 复制调用约定

`copy_abi` 使用下列字段。生成代码从 PUSHAD 保存的现场取出输入，保持通用寄存器与
EFLAGS，并按当前加载位置寻址复制表和恢复数据。

| 字段 | 默认 | 含义 |
| --- | --- | --- |
| `descriptor_register` | `ebx` | 指向载荷描述符的输入寄存器 |
| `destination_register` | `esi` | 复制目标的输入寄存器 |
| `source_rva_offset` | `16` | 描述符内源 RVA 的 DWORD 偏移 |
| `size_offset` | `8` | 描述符内复制长度的 DWORD 偏移 |
| `copy_stack_bytes` | `0` | 复制 helper 的 RET N 栈清理字节数 |
| `noop_stack_bytes` | `8` | 被替代的第二个调用的 RET N 栈清理字节数 |

寄存器支持 EAX、EBX、ECX、EDX、ESI、EDI、EBP，两个角色不能使用同一寄存器；
不支持 ESP。描述符偏移为 0～`0x7fffffff`；栈清理为 0～`0xfffc` 的 4 字节整数倍。
ABI 必须来自当前调用点的证据，配置验证不能证明寄存器的实际业务含义。

旧 Python 调用中的 `copy_destination_register` 仍有效。
同时使用新旧选项时不得冲突，建议新配置统一使用 `RuntimeCopyABI`。
现有自动捕获适配器只支持已验证的 EBX / ESI 描述符布局与传统谓词形态；
扩展复制 ABI 适用于已恢复清单的构建，不能视为自动捕获也已适配。

## Windows 运行兼容

`windows_compat.directory_query` 默认为 `false`。
启用时，启动代码确认 KernelBase 的导入槽仍指向原始 ntdll 函数，才安装进程内适配器。
适配器先调用 `NtQueryDirectoryFileEx`；仅返回
`STATUS_INVALID_DEVICE_REQUEST`（`0xc0000010`），且查询标志只包含重启和单项返回
两位时，才转换为 `NtQueryDirectoryFile`。原生成功、其他错误、扩展标志保持原结果。
所需模块、导出或导入槽不匹配时跳过安装。

`windows_compat.temp_subdirectory` 默认为 `null`，可单独配置而不启用查询回退。
启用时按 EXE 的实际 Unicode 路径创建相对目录的每一级，确认目录存在后设置当前进程的
`TEMP` 与 `TMP`。路径可包含空格、多级目录和 Unicode；拒绝盘符、根路径、`..`、
保留设备名及无效路径段。使用 1024 个 UTF-16 单元的缓冲区，路径截断或容量不足时
保留原环境变量。相对路径约束不对目录联接点或符号链接作物理隔离保证。

`windows_compat.dpi_aware` 默认为 `false`，可单独启用。在原始入口前，从已加载的
`user32.dll` 解析并调用 `SetProcessDPIAware`，让窗口与 GDI 桌面截图使用相同的物理像素
坐标。这可修正旧引擎在高 DPI 缩放下把桌面、标题栏或错位画面截入转场的问题。
启用后窗口按游戏的原生像素大小显示，不再由系统自动放大；仅对已验证有此问题的样本配置。
模块或接口不可用时跳过调用，其他兼容选项继续执行。

启动代码保持现场并转回原始自解码入口。它不修改系统 DLL、注册表或全局环境变量。
这些选项只解决相应运行兼容问题，不补齐资源或缺失的 DLL。
旧 `windows_directory_compat=True` 仍映射为查询回退及 `.exerepair\tmp` 临时目录；
新配置使用 `WindowsRuntimeCompat` 将各项独立设置。

## 字段模板与 API

以下是字段模板，尖括号内容必须替换为当前输入的实际验证结果；不能直接用于修复。

```json
{
  "format": "exerepair.repair-profile.v1",
  "name": "local-payload-plan",
  "baseline_sha256": "<64 hexadecimal characters>",
  "baseline_size": "<input size in bytes>",
  "engine_sha256": "<64 hexadecimal characters>",
  "engine_base_delta": "<runtime engine delta>",
  "vm_table_offset": "<decoded engine VM table offset>",
  "vm_table_count": "<VM table count>",
  "ksa_index": "<first native call index>",
  "prga_index": "<second native call index>",
  "ksa_operand": "<first original operand>",
  "prga_operand": "<second original operand>",
  "payloads": [
    {
      "source_rva": "<payload source RVA>",
      "source_offset": "<payload source file offset>",
      "size": "<payload size>",
      "flags": "<payload flags>",
      "crc32": "<clear payload CRC32>",
      "clear_sha256": "<64 hexadecimal characters>"
    }
  ],
  "gate": {"mode": "explicit"},
  "engine_edits": [
    {
      "anchor": "vm_record",
      "location": "<verified VM index>",
      "displacement": 28,
      "expected": "<original bytes in hexadecimal>",
      "replacement": "<equal-length replacement bytes in hexadecimal>",
      "symbol": "verified continuation operand"
    }
  ],
  "copy_abi": {
    "descriptor_register": "ebx",
    "destination_register": "edi",
    "source_rva_offset": 16,
    "size_offset": 8,
    "copy_stack_bytes": 0,
    "noop_stack_bytes": 8
  },
  "windows_compat": {
    "directory_query": true,
    "temp_subdirectory": ".exerepair/tmp",
    "dpi_aware": true
  }
}
```

API 使用同一加载器、构建器和发布服务：

```python
import json
from pathlib import Path
from exerepair.api import RepairService, load_repair_profile, repair_profile_document

plan_path = Path("repair-profile.json")
plan = load_repair_profile(plan_path)
Path("profile-copy.json").write_text(
    json.dumps(repair_profile_document(plan), ensure_ascii=False, indent=2) + "\n",
    encoding="utf-8",
)
service = RepairService()
inspection = service.inspect("TARGET.exe", repair_profile=plan_path)
result = service.repair(
    inspection.source_path,
    Path("output") / "OUTPUT.exe",
    repair_profile=plan_path,
    manifest=Path("cache") / "recovered-payloads.json",
)
print(result.output_sha256)
```

## 构建与验证范围

载荷复制构建支持现有 PE32 Enigma 引导与 72 字节 VM 记录格式。
首选映像基址可以不同于 `0x400000`，但仍校验 ASLR 开关、空白节表槽、PE32
地址及大小范围、回封容量、引擎重提取和完整补丁重放。其他保护格式或 PE32+
需要其对应构建流程，不能仅更换 JSON 字段获得支持。

新增节按各节的映像范围和 `SizeOfImage` 计算位置：非零 `VirtualSize` 描述映像范围，
为零时使用 `SizeOfRawData`。保护壳的原始容器可能在磁盘上远大于映像范围，
这些额外文件字节不会被转换成新增节之前的虚拟地址间隙。

发布保留原 EXE，拒绝将任何产物写到输入、配置或恢复清单及其硬链接上；覆盖不同的
现有产物需要 `--force`。报告记录实际复制 ABI、修改位置、Windows 选项及回退策略。
`runtime_launch_verified` 始终由构建器置为 `false`，实际启动、资源加载、存档和退出
需要另行验收。合成 PE、指令级回归和真实输入的离线重建分别提供证据。

[返回文档索引](README.md)
