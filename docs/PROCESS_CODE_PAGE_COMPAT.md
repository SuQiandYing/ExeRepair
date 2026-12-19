# 进程代码页兼容

此功能将 Windows 应用程序 manifest 的 `activeCodePage` 设置合并到新的 EXE 副本中。
它适用于依赖 ANSI 文本编码的普通 x86/x64 Windows 程序，不根据游戏名、引擎版本、
固定 RVA 或用户系统的当前语言选择配置。独立代码页模式不启动输入程序；
普通修复中的自动识别随通用候选的运行时探测执行。

## 独立使用

```powershell
python main.py TARGET.exe --active-code-page ja-JP -o TARGET_compatible.exe
```

省略 `--output` 时输出为同目录的 `TARGET_compatible.exe`。
输入文件必须保持原样，输出同路径或指向输入的硬链接都会被拒绝。
同样的输入和参数可以重复执行；不同内容的现有产物需要显式指定 `--force` 才能替换。
此模式只与 `--output` 和 `--force` 组合使用。

| 设置 | 进程 ANSI 代码页 | 最低系统 |
| --- | --- | --- |
| `ja-JP` | 932，日文 | Windows 11 |
| `zh-CN` | 936，简体中文 | Windows 11 |
| `zh-TW` | 950，繁体中文 | Windows 11 |
| `ko-KR` | 949，韩文 | Windows 11 |
| `UTF-8` | 65001 | Windows 10 1903 |
| `Legacy` | 系统默认 ANSI 代码页 | Windows 11 |

也可以传入 Windows 支持的其他区域名称，由目标 Windows 解析。
构建时检查名称形式；它不验证目标计算机是否支持某个自定义区域名称。
旧系统可能忽略相关配置，生成成功不能替代目标系统上的运行验证。
微软的行为定义见[应用程序 manifest 文档](https://learn.microsoft.com/en-us/windows/win32/sbscs/application-manifests#activecodepage)。

## 普通修复中的自动识别

桌面拖入后的“修复副本”、普通 CLI 修复和 `RepairService.repair()` 使用同一条流程。
通用 PE32 候选进行运行时探测时，会检查资源目录中的 `.ini`、`.cfg` 和 `.txt` 文本；
资源目录默认为 EXE 所在目录，也可以在界面或 API 中另行指定。
文件必须能同时按 CP932 和 CP936 严格解码，且 CP932 结果包含日文平假名或片假名、
CP936 结果不同且不含这些假名，才构成自动选择 `ja-JP` 的证据。
此判断与宿主当前代码页无关，也不根据游戏名称或固定 RVA 选择语言。

识别结果随已绑定的通用修复配置传给构建器，并合并到本次输出 EXE 的进程 manifest；
无需对修复结果再单独运行代码页命令。安装注册表分支和模块检查分支均可携带该设置。
集成修复将资源目录与 manifest 一并追加到 `.rstate` 状态节，不额外添加 `.compat` 节。
报告的 `helper_layout.active_code_page` 和 `helper_layout.active_code_page_minimum_os`
记录最终配置；`runtime_launch_verified` 仍表示生成器是否验证过最终产物的实际启动。

这是一项有限的日文编码启发式，不能识别所有 CP932 文件或其他语言的编码。
没有明确证据时保留未设置状态；独立代码页模式由调用者显式选择区域。
两条流程都不写入系统注册表或修改操作系统区域设置。

## Python 接口

服务接口负责读取输入、发布副本和生成验证文件：

```python
from exerepair.api import RepairService

result = RepairService().code_page_compatibility(
    "TARGET.exe", "TARGET_compatible.exe", locale="ja-JP",
)
print(result.output_path)
print(result.verification_path)
```

已有自己的文件发布流程时，可以直接调用纯构建函数：

```python
from exerepair.api import build_code_page_compatibility

built = build_code_page_compatibility(original_exe_bytes, "zh-TW")
# built.data：新 EXE；built.patch：可重放差异；built.report：构建验证结果。
```

## 保留内容和失败条件

独立代码页模式将重建后的资源目录和进程 manifest 优先追加到现有末尾数据节，保留节数和权限。
该节必须位于文件末尾和映像末尾、按文件边界对齐，没有未落盘的虚拟尾部，
并且可读、含初始化数据，且不可执行、不可共享、不可丢弃。
不满足这些条件时，使用新增的只读 `.compat` 节；不会搬移原始节或文件尾。
原始节的 RVA、文件位置及已有内容保持不变；复用末节时只扩展它的大小。
原始文件尾保持原位置和内容。
原有图标、版本信息、命名资源和其他资源的有效数据继续引用原 RVA。
只更新 EXE 进程 manifest 的资源 ID 1，并同时处理它的所有语言版本。
其他 manifest ID 保留原文；没有 ID 1 时创建一个语言中立的进程 manifest。
已有的权限、DPI 和程序集依赖设置保留，manifest XML 的序列化格式可能变化。

程序入口、ASLR 和 DEP 标志保持原值。PE 头中的节数、资源目录、映像大小、
初始化数据大小和校验和随资源布局更新；补丁可从原文件逐字节重放为新文件。
发布流程保存 `.baseline.exe`、`.DIFF.json`、`.VERIFICATION.json` 和 `.ROLLBACK.sh`。
验证报告单独记录静态检查与实际启动，构建器不会声称已运行目标程序。

独立模式报告的 `resource_layout` 区分 `extend-last-section` 和 `append-section`。

以下输入会明确报错：DLL、非 x86/x64 PE、带数字签名的输入、末节不可扩展且没有足够空白节表槽的文件、
无效资源目录、损坏的进程 manifest，以及新增资源超出 PE 地址范围的文件。
构建器不会剥除数字签名，也不会搬移原始节来制造空间。

## 适用范围和验证

配置应与程序实际使用的文本编码一致。`ja-JP` 可解决程序将 CP932 字节当作其他
ANSI 代码页解码时产生的路径、键名或文本问题。此功能本身不提供安装信息、资源文件或存档，
也不更改程序显式指定的代码页、系统 UI 语言、日期格式或区域检查逻辑。
它不是完整的区域模拟器，不能承诺所有游戏都兼容。

自动回归覆盖 PE32/PE32+、无资源输入、多语言 manifest、命名资源、组件 manifest 保留、
末节复用及权限保留、不可复用时的独立资源节、原始数据保留、补丁重放、CLI、发布冲突和输入别名保护。
在 Windows 11 build 26200、系统 ACP 936 环境下，还使用本地自制的 x86/x64 测试 EXE
实际调用 `GetACP` 并通过退出码返回结果：两种资源布局、原始程序及上述六种设置共 28 次加载，
均返回预期代码页。该结果证明当前 Windows 上的加载行为；其他游戏需单独运行验收。

自动识别与安装目录兼容的完整流程见[光盘与安装目录兼容](DISC_CHECK_REPAIR.md)。

[返回文档索引](README.md)
