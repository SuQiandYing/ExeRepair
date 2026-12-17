# 开发验证与性能工具

本目录为独立开发脚本，不作为主程序运行时入口。

## 可选：自行构建 Windows EXE

在 Windows 上从项目根目录执行以下命令。
先创建项目外的局部 Python 环境；已有该环境时可跳过第一行：

```powershell
python -m venv ..\exerepair-build\python
..\exerepair-build\python\Scripts\python -m pip install -e ".[recovery,analysis,release]"
..\exerepair-build\python\Scripts\python tools\build_exe.py --work-dir ..\exerepair-build\freeze
```

构建输出为 GUI `dist/ExeRepair.exe` 和命令行 `dist/ExeRepair-cli.exe`。
产物内置 Python、Tk 拖放数据、aPLib 完整发行包、
Keystone、Capstone、Frida、NumPy/Numba；CUDA/WGPU 仍是可选设备后端。
两份 EXE 均可独立使用，无需源码目录或 Python 环境。
脚本将 spec、中间文件和依赖版本清单写入 `--work-dir`，`--output` 可修改发行目录。
游戏配置、恢复清单、载荷与测试数据不进入工具。

## 局部 CUDA 准备与隔离构建

```powershell
..\exerepair-build\python\Scripts\python -m pip install -e ".[dev,cuda]"
..\exerepair-build\python\Scripts\python tools\prepare_cuda_runtime.py
..\exerepair-build\python\Scripts\python tools\build_release.py

# 构建前按兼容设备准备 CUDA
..\exerepair-build\python\Scripts\python tools\build_release.py --cuda --output dist
```

`prepare_cuda_runtime.py` 共用安装命令 `exerepair-cuda` 的实现。按设备与驱动选择兼容版本，校验官方压缩包的 SHA-256 和长度，在当前环境内发布编译库、头文件和许可。支持 `--output`、`--release`、`--refresh`；无兼容设备时明确跳过。

`build_release.py` 在隔离的构建环境中生成源码包和 wheel，默认写入 `dist/`，`--output` 可改目录。`--cuda` 仅准备本地组件，发行包仍只含项目模块、设备筛选代码和必要 aPLib 包。CUDA 驱动与编译组件由各机器在本地准备，环境、缓存和测试目录不进入 wheel。

## 补丁重放检查

`verify_repair_dev.main(argv)` 接收 `baseline`、`modified` 与可选 `--diff`。
未指定差异时读取生成副本旁的同名 `.DIFF.json`，调用 `apply_binary_patch()`，
要求重放输出与修改文件逐字节一致。成功打印输入/输出 SHA-256、
`patch_replay_verified: true` 和 `runtime_launch_verified: false`；失败打印 stderr 并返回 `2`。
脚本只读文件，不启动目标程序，不修改输入。

```powershell
python tools\verify_repair_dev.py --help
python tools\verify_repair_dev.py .\samples\BASELINE.exe .\output\OUTPUT.exe --diff .\output\OUTPUT.exe.DIFF.json
```

## 合成 OpenCL 基准

`benchmark_recovery_dev.main()` 接收：

| 参数 | 默认值 | 行为 |
| --- | --- | --- |
| `--package-root` | 必填 | 待测源码根目录，加入 Python 搜索路径 |
| `--count` | `2^23` | 每轮扫描数；当前内置合成向量要求已知候选落入区间 |
| `--rounds` | `3` | 正式计时轮数，需为正值 |
| `--output` | 必填 | JSON 报告路径 |

脚本构造合成数据，用 aPLib 压缩，再进行 CPU/GPU 位图对照、高位范围检查、
缓冲区重复调用、预热与正式扫描。各轮位图摘要必须一致；
记录设备、工作组、初始化时间、每轮时间、中位数与吞吐。
需要 Windows、匹配位数的 aPLib、NumPy/Numba 和可用 OpenCL GPU，不自动降级。
该脚本当前以断言验证合成工作负载，不是任意范围的通用参数校验器。

```powershell
python tools\benchmark_recovery_dev.py --help
python tools\benchmark_recovery_dev.py --package-root . --count 8388608 --rounds 3 --output .\reports\benchmark.json
```

基准反映当前设备与合成任务，不等于完整首次恢复耗时。
工具处理显式指定的输入；重放验证与合成基准不执行目标程序。

## 模块、类型与逐项接口

以下签名来自当前源码，包括私有辅助函数和兼容接口。类型注解未声明的接口按上方功能流程解释；属性读取不产生文件输出。表中明确抛出的异常不穷尽依赖调用可能向上传播的异常。

### `benchmark_recovery_dev.py`

合成 OpenCL 基准与独立 CPU 对照，写出 JSON。

| 函数签名 | 功能、结果与边界 |
| --- | --- |
| `main()` | 解析本模块参数并执行所述入口；返回退出状态，具体输入见本节说明。 |


### `verify_repair_dev.py`

只读补丁重放检查，输出文件摘要与验证层级。

| 函数签名 | 功能、结果与边界 |
| --- | --- |
| `main(argv=None)` | 解析本模块参数并执行所述入口；返回退出状态，具体输入见本节说明。 明确抛出：`RecoveryError`。 |


## 对应验证

以下命令从项目根目录执行。

```powershell
python tools/verify_repair_dev.py --help
python tools/benchmark_recovery_dev.py --help
```

[返回项目总说明](../README.md)
