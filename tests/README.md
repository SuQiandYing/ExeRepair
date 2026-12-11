# 回归测试与验证边界

本目录用 pytest 验证格式、算法、重建、资源生命周期和应用接口。夹具由本项目按格式和调用约定构造，测试数据只用于开发验证。

## Enigma 覆盖

| 文件 | 验证功能 |
| --- | --- |
| `test_enigma_bootstrap.py` | PE32 旧式引导与引擎提取 |
| `test_enigma_recovery.py` | 算法向量、配置/节、salt、EVB V1/V3、路径保护和应用路由 |
| `test_enigma_integration.py` | 静态识别、外部布局、独占创建、目录发布和 CLI 兼容 |
| `test_enigma_static.py` | x86/x64 投影、runtime 记录边界、导入回读、Raw 扩容及系统校验和对照 |
| `test_enigma_cpu.py` | 共用指令语义、子寄存器、已知位、条件分支、重叠内存、标志及乘除法 |
| `test_enigma_layout.py` | token 与原生扩展、完整配置字段、非零导入密钥和 x86/x64 API 转发桩 |
| `test_enigma_vm.py` | 图恢复、分支/循环、宿主内存、内部调用、continuation、原生执行、头字段、数据地址及重定位 |
| `test_enigma_rebuild.py` | 多 VM 入口与真实导入表、编码入口、TLS/BSS、重定位、x64 启动桥及异常表恢复 |
| `test_enigma_embedded.py` | 实际计数 XOR/LZ 引导到 Loader context、完整 EXE/EVB 发布及失败清理 |
| `test_enigma_devices.py` | CPU 边界、设备选择、可选 CUDA/WGPU 实机与全部节的候选复核 |
| `test_cuda_runtime.py` | 官方清单与摘要、局部准备/复用、路径检查、Linux 库别名与预加载、发布失败恢复 |
| `pe_execution.py` | 独立验证进程执行 x86/x64 指令和重建映像，检查寄存器、标志、栈及宿主内存 |

## 现有流程覆盖

| 文件或分组 | 验证功能 |
| --- | --- |
| `test_pe.py` / `test_pe_overlapping_raw.py` | PE32/PE32+、截断、位数、Raw 重叠、RVA 范围 |
| `test_stub.py` / `test_crypto.py` | 容器版本、CRC、名称、签名、XOR 和算法向量 |
| `test_application.py` / `test_program.py` | 加载、提取、资源、伴随文件、逐项失败和结果对象 |
| `test_runtime_repair.py` | BCJ、清单摘要、补丁重放、别名、事务发布、VM 锚点及多寄存器 / 布局 / RET N 调用约定 |
| `test_repair_profiles.py` | 外部载荷 JSON、完整合成 PE 的实际构建、不同首选基址、大小溢出、身份和证据保护、CLI / API / 桌面路由 |
| `test_directory_compat.py` | 原生查询结果保留、旧错误回退、标志转换、IAT 保护、独立临时目录、Unicode 与容量边界 |
| `test_native_repair.py` / `test_native_discovery.py` | 原生跳板、字节保护、重定位、输入证据及临时探测生命周期 |
| `test_disc_*.py` / `test_portable_setup.py` | 光盘结构、外部配置、安装目录兼容、Unicode、运行时证据和事务发布 |
| `test_opencl_filter.py` | 后端缓冲区复用、输入更新、扩容释放和参数边界 |
| `test_cli.py` / `test_api_exports.py` / `test_launcher.py` | 公共接口、命令参数、退出码与启动工作目录 |
| `test_architecture.py` / `test_viewmodel.py` | 依赖方向、控制器状态、失败状态和输出路径 |

## 执行

在项目环境内安装开发依赖：

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -e ".[dev,verification]"
.\.venv\Scripts\python -B -m pytest -q -p no:cacheprovider
.\.venv\Scripts\python -m ruff check --no-cache exerepair tests tools
```

设备验证需要对应的可选依赖和实际设备：

```powershell
.\.venv\Scripts\python -m pip install -e ".[cuda,wgpu]"
$env:EXEREPAIR_TEST_GPU = "1"
.\.venv\Scripts\python -B -m pytest tests/test_enigma_devices.py -q -p no:cacheprovider
```

默认不初始化 GPU；显式启用后设备不可用会导致验证失败。Unicorn 仅用于指令执行验证，不属于产品运行依赖。缺少它时相关测试明确跳过。两项原生发现测试可通过 `EXEREPAIR_TP03_FIXTURE` 指向本地匹配样本，否则跳过；跳过项不计作验收通过。

临时文件由 pytest 管理。完整 PE 测试重新解析节和目录，在指定基址执行，验证入口、TLS、异常表与重定位；CUDA/WGPU 验证搜索边界、输入复用、关闭后行为及多节候选。

回归结果不替代实际目标的启动、资源加载与运行回滚。发布前还应隔离构建和安装 wheel，验证 CLI、API 及所需数据文件，确认发行包不带环境、缓存或测试目录。

[返回项目总说明](../README.md)
