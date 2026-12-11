# 文档索引

本目录按使用方式、架构和处理流程组织说明，不包含执行入口。
项目根 README 提供安装、命令行、桌面操作、公共 API 与输出文件说明。
示例统一使用通用文件名和相对目录。

| 文档 | 阅读内容 |
| --- | --- |
| [DESIGN.md](DESIGN.md) | 分层、加载、发布、并发与验证 |
| [ENIGMA_RUNTIME_REPAIR.md](ENIGMA_RUNTIME_REPAIR.md) | Enigma 静态配置、section、salt 搜索与 EVB 功能说明 |
| [ENIGMA_STATIC_ENGINE.md](ENIGMA_STATIC_ENGINE.md) | x86/x64 引导、完整布局、runtime、VM 反编译、PE 重建、CUDA 准备及支持边界 |
| [NATIVE_CALL_REPAIR.md](NATIVE_CALL_REPAIR.md) | 调用保护检查、跳板、重定位与容器重建 |
| [DISC_CHECK_REPAIR.md](DISC_CHECK_REPAIR.md) | 光盘与安装目录兼容、Unicode 字符串契约、保护及验证边界 |
| [REPAIR_WORKFLOWS.md](REPAIR_WORKFLOWS.md) | 流程选择、参数契约与验证步骤 |
| [PAYLOAD_REPAIR_PROFILES.md](PAYLOAD_REPAIR_PROFILES.md) | 外部载荷 JSON、VM 修改定位、复制 ABI、Windows 独立兼容与支持边界 |
| [ENIGMA_PE32_1_31_COMPAT.md](ENIGMA_PE32_1_31_COMPAT.md) | PE32 Enigma 1.31 动态基址配置的运行时捕获、载荷恢复和验证边界 |

## 维护约定

- 按功能、输入、处理步骤、输出和错误说明接口。
- 使用 `TARGET.exe`、`OUTPUT.exe` 等示例名，不列举目标程序或分发平台。
- 配置通过代码或显式 JSON 管理；用户说明只给字段模板，不复制目标摘要、固定偏移或个别输入名单。
- 格式与字节保护检查以实际接口为准；描述方式不改变校验规则。
- 验证记录与使用说明分开保存，不将个人电脑路径写入项目 Markdown。
- 更新接口文档时同步检查相对链接、目录覆盖及示例参数。

[返回项目总说明](../README.md)
