"""Command-line entry point for inspection, extraction, and repair."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .application import ContainerService, ExtractionOptions
from .application.recovery import RepairService
from .application.enigma import EnigmaService
from .domain.errors import OperationError
from .domain.models import PatchMode
from .domain.recovery import DiscCheckProfile, NativeCallProfile
from .launcher import launch_from_folder
from .adapters.enigma_output import publish_files, write_new_file
from .formats.enigma_unpack import EnigmaLayout


def _path_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("executable", nargs="?", type=Path, help="目标 EXE 路径")
    parser.add_argument("rva", nargs="?", help="devirt 模式的十六进制 VM 入口 RVA")
    parser.add_argument("-i", "--inspect", action="store_true", help="仅显示信息，不写出副本")
    parser.add_argument("-o", "--output", type=Path, help="输出路径")
    parser.add_argument("--gui", action="store_true", help="打开图形界面")
    parser.add_argument("--active-code-page", metavar="LOCALE",
                        help="仅生成进程代码页兼容副本，如 ja-JP；UTF-8 以外的设置需要 Windows 11")
    parser.add_argument("--enigma", action="store_true", help="使用静态 Enigma 配置/节/EVB 恢复流程")
    parser.add_argument("--enigma-metadata-rva", type=lambda value: int(value, 0), help="手动指定 Enigma 元数据 RVA；省略时静态分析入口")
    parser.add_argument("--enigma-salt", type=lambda value: int(value, 0), help="已知 Enigma 32 位 section salt")
    parser.add_argument("--mode", choices=("unpack", "runtime", "scan", "devirt"), help="Enigma 静态操作；指定后自动启用 --enigma")
    parser.add_argument("--enigma-layout", type=Path, help="外部 Loader 布局 JSON（copies 及可选重建字段）")
    parser.add_argument("--enigma-loader", type=Path, help="已解密的 RVA 映射 Loader DLL")
    parser.add_argument("--mod", choices=("cuda", "wgpu", "cpu"), dest="enigma_backend", help="Enigma 原生搜索后端，与 --backend 二选一")
    parser.add_argument("--force", action="store_true", help="允许替换不同的现有输出")
    parser.add_argument(
        "--run",
        action="store_true",
        help="以 EXE 所在目录为工作目录启动，不修改输入文件",
    )
    parser.add_argument(
        "--wait",
        action="store_true",
        help="与 --run 一起使用，等待目标退出或达到超时",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        help="与 --run --wait 一起使用的等待秒数；超时后目标继续运行",
    )
    parser.add_argument(
        "--launch-arg",
        action="append",
        default=[],
        dest="launch_args",
        help="传给目标程序的参数；可重复指定",
    )


def _recovery_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--disc-profile",
        type=Path,
        help="显式指定光盘检查 JSON 配置；必须匹配目标完整摘要和长度",
    )
    parser.add_argument(
        "--repair-profile",
        type=Path,
        help="显式载荷修复 JSON 配置；按身份、VM 记录、原字节和复制 ABI 校验",
    )
    parser.add_argument(
        "--recovery-manifest",
        type=Path,
        help="复用已经校验的载荷清单",
    )
    parser.add_argument("--work-dir", type=Path, help="恢复缓存与隔离探测目录")
    parser.add_argument("--aplib-dll", type=Path, help="覆盖内置压缩器 DLL")
    parser.add_argument("--backend", choices=("auto", "opencl", "cpu", "cuda", "wgpu"), default="auto")
    parser.add_argument("--search-start", type=lambda value: int(value, 0), default=0)
    parser.add_argument("--search-count", type=lambda value: int(value, 0), default=1 << 32)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="exerepair",
        description="EXE 恢复工具（容器提取 / 配置驱动修复）",
    )
    _path_options(parser)
    _recovery_options(parser)
    return parser


def _print_program(program) -> None:
    stub = program.stub
    active = sum(patch.mode is not PatchMode.None_ for patch in stub.patches)
    rows = (
        ("版本", str(stub.level)),
        ("壳大小", f"{program.wrapper_size:08X}"),
        ("加密配置大小", f"{stub.size:08X}"),
        ("模式", str(stub.config.mode)),
        ("主程序版本", program.executable_version),
        ("主程序大小", f"{program.executable_size:08X}"),
        ("有效加密区块", str(active)),
    )
    for label, value in rows:
        print(f"{label}: {value}")


def _enigma_command(target: Path, args) -> int:
    if args.run or args.gui or args.recovery_manifest is not None or args.force:
        raise ValueError("--enigma 不能与 --run、--gui、--recovery-manifest 或 --force 一起使用")
    if args.wait or args.timeout is not None or args.launch_args:
        raise ValueError("启动参数不能与 Enigma 静态操作一起使用")
    mode = args.mode or "unpack"
    if args.enigma_backend is not None and args.backend != "auto":
        raise ValueError("--mod 与 --backend 只能指定一个")
    if mode != "unpack" and (args.enigma_backend is not None or args.backend != "auto" or args.enigma_salt is not None
                              or args.enigma_metadata_rva is not None or args.enigma_layout is not None or args.enigma_loader is not None
                              or args.search_start != 0 or args.search_count != 1 << 32 or args.inspect):
        raise ValueError("配置、检查和搜索参数仅支持 Enigma unpack 模式")
    if mode != "devirt" and args.rva is not None:
        raise ValueError("只有 devirt 模式接受 VM 入口 RVA")
    rva = None
    if mode == "devirt":
        if args.rva is None:
            raise ValueError("devirt 模式需要十六进制 VM 入口 RVA")
        rva = int(args.rva, 16)
        if not 0 <= rva < 1 << 32:
            raise ValueError("VM 入口 RVA 超出 32 位范围")
    service = EnigmaService()
    if mode == "runtime":
        runtime = service.extract_runtime(target)
        if args.output is None:
            publish_files(target.absolute().with_name("unpack"), [(Path("runtime.dll"), runtime)])
            output = target.absolute().with_name("unpack") / "runtime.dll"
        else:
            output = args.output
            write_new_file(output, runtime)
        print(f"Runtime: {output}", file=sys.stderr)
        return 0
    if mode == "scan":
        output = "".join(f"0x{entry:08x}\n" for entry in service.scan(target))
        if args.output is not None:
            write_new_file(args.output, output.encode("utf-8"))
        else:
            sys.stdout.write(output)
        return 0
    if mode == "devirt":
        code = service.devirtualize(target, rva, output=args.output)
        if args.output is None:
            sys.stdout.write(code.assembly)
        print(f"{code.architecture}: {len(code.code)} bytes, code RVA=0x{code.rva:x}", file=sys.stderr)
        return 0
    layout = EnigmaLayout.from_dict(json.loads(args.enigma_layout.read_text(encoding="utf-8-sig"))) if args.enigma_layout is not None else None
    loader = args.enigma_loader.read_bytes() if args.enigma_loader is not None else None
    configuration_options = {"metadata_rva": args.enigma_metadata_rva, "loader": loader, "layout": layout}
    if args.inspect:
        inspection = service.inspect(target, **configuration_options)
        print(f"PE 位数: {inspection.bitness}")
        print(f"映像基址: 0x{inspection.image_base:x}")
        print(f"入口 RVA: 0x{inspection.entry_rva:x}")
        print(f"节数量: {inspection.section_count}")
        if inspection.configuration is None:
            print("未解析元数据；提供 --enigma-metadata-rva 可继续配置检查")
        else:
            print(f"描述符数量: {len(inspection.configuration.descriptors)}")
            print(f"Loader 上下文: {'已提供' if inspection.configuration.context is not None else '未提供'}")
        return 0
    output = args.output or target.with_name("unpack")
    result = service.recover(
        target,
        **configuration_options,
        salt=args.enigma_salt,
        backend=args.enigma_backend or args.backend,
        search_start=args.search_start,
        search_count=args.search_count,
        output_directory=output,
        progress=lambda message: print(message, file=sys.stderr, flush=True),
    )
    print(f"section salt: {'已恢复' if result.salt is not None else '未加密'}")
    print(f"恢复节: {len(result.recovered_sections)}")
    print(f"EVB 文件: {len(result.evb_files)}")
    print(f"输出目录: {result.output_directory}")
    if result.output_executable is not None:
        print(f"重建 EXE: {result.output_executable}")
    return 0


def _inspect_or_repair(target: Path, args) -> int:
    service = RepairService()
    profile_options = {name: getattr(args, name) for name in ("disc_profile", "repair_profile")
                       if getattr(args, name) is not None}
    inspection = service.inspect(target, **profile_options)
    profile = inspection.profile
    print(f"修复配置: {profile.name}")
    print(f"原始 SHA256: {profile.baseline_sha256}")
    if getattr(inspection, "repair_profile_path", None) is not None:
        print(f"配置文件: {inspection.repair_profile_path}")
    if isinstance(profile, DiscCheckProfile):
        if profile.requires_runtime_discovery:
            print("修复类型: 待运行时验证的光盘检查候选；将运行临时副本并复制部分相邻数据，临时目录不是安全沙箱")
        else:
            print("修复类型: 光盘检查兼容；不捕获、不搜索密钥、不依赖压缩器")
        if profile.runtime_note:
            print(f"运行提示: {profile.runtime_note}")
    elif isinstance(profile, NativeCallProfile):
        if profile.requires_runtime_discovery:
            print("修复方法: 已识别结构候选；修复时仍需运行时验证原生调用")
        else:
            print("修复方法: 已定位的原生 executeAPI 调用；不捕获、不搜索密钥")
    else:
        if profile.static_metadata_rva is not None:
            print("修复方法: 静态元数据恢复；不启动目标程序")
        print(f"载荷数量: {len(profile.payloads)}" if profile.payloads else "载荷: 从已校验元数据恢复")

    if args.inspect:
        print("已完成静态检查；未启动进程或读取激活信息")
        return 0

    result = service.repair(
        target,
        args.output,
        manifest=args.recovery_manifest,
        work_dir=args.work_dir,
        aplib_dll=args.aplib_dll,
        backend=args.backend,
        search_start=args.search_start,
        search_count=args.search_count,
        overwrite=args.force,
        progress=lambda message: print(message, flush=True),
        **profile_options,
    )
    print(f"输出: {result.output_path}")
    print(f"输出 SHA256: {result.output_sha256}")
    print(f"补丁: {result.diff_path}")
    print(f"校验: {result.verification_path}")
    print(f"回滚: {result.rollback_path}")
    return 0



def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_intermixed_args(argv)
    if args.disc_profile is not None and args.repair_profile is not None:
        parser.error("--disc-profile 与 --repair-profile 不能同时使用")
    if args.active_code_page is not None:
        if args.executable is None:
            parser.error("--active-code-page 必须提供目标 EXE")
        if (args.enigma or args.mode is not None or args.gui or args.run or args.inspect
                or args.disc_profile is not None or args.repair_profile is not None
                or args.recovery_manifest is not None or args.work_dir is not None
                or args.aplib_dll is not None or args.rva is not None or args.wait
                or args.timeout is not None or args.launch_args
                or args.enigma_metadata_rva is not None or args.enigma_salt is not None
                or args.enigma_layout is not None or args.enigma_loader is not None
                or args.enigma_backend is not None or args.backend != "auto"
                or args.search_start != 0 or args.search_count != 1 << 32):
            parser.error("--active-code-page 是独立兼容模式，只能与 --output、--force 一起使用")
        try:
            result = RepairService().code_page_compatibility(
                args.executable, args.output, locale=args.active_code_page,
                overwrite=args.force, progress=lambda message: print(message, flush=True),
            )
        except (OSError, ValueError) as failure:
            print(f"exerepair: {failure}", file=sys.stderr)
            return 2
        print(f"输出: {result.output_path}")
        print(f"进程代码页: {args.active_code_page}")
        print(f"输出 SHA256: {result.output_sha256}")
        print(f"补丁: {result.diff_path}")
        print(f"校验: {result.verification_path}")
        print(f"回滚: {result.rollback_path}")
        return 0
    if args.enigma or args.mode is not None:
        if args.disc_profile is not None:
            parser.error("--disc-profile 不能与 --enigma 一起使用")
        if args.repair_profile is not None:
            parser.error("--repair-profile 不能与 --enigma 一起使用")
        if args.executable is None:
            parser.error("--enigma 必须提供目标 EXE")
        try:
            return _enigma_command(args.executable, args)
        except BrokenPipeError:
            return 0
        except (OSError, ValueError, KeyError, TypeError) as failure:
            print(f"exerepair: {failure}", file=sys.stderr)
            return 2
    if args.rva is not None or args.enigma_metadata_rva is not None or args.enigma_salt is not None or args.enigma_layout is not None or args.enigma_loader is not None or args.enigma_backend is not None:
        parser.error("Enigma 专用参数需要 --enigma 或 --mode")
    if args.backend in ("cuda", "wgpu"):
        parser.error("CUDA/WGPU 后端需要 --enigma 或 --mode")
    if args.run:
        if args.executable is None:
            parser.error("--run 必须提供目标 EXE")
        if args.inspect or args.output is not None or args.gui or args.force:
            parser.error("--run 不能与 --inspect、--output、--gui 或 --force 同时使用")
        if args.disc_profile is not None:
            parser.error("--disc-profile 不能与 --run 一起使用")
        if args.repair_profile is not None:
            parser.error("--repair-profile 不能与 --run 一起使用")
        if args.timeout is not None and not args.wait:
            parser.error("--timeout 必须与 --run --wait 一起使用")
        try:
            launched = launch_from_folder(
                args.executable,
                args.launch_args,
                wait=args.wait,
                timeout=args.timeout,
            )
        except (OSError, ValueError) as error:
            print(f"exerepair: 启动失败：{error}", file=sys.stderr)
            return 2
        print(f"启动文件: {launched.executable}")
        print(f"工作目录: {launched.working_directory}")
        print(f"PID: {launched.process_id}")
        if launched.timed_out:
            print("状态: 等待超时，目标进程仍在运行")
        elif launched.return_code is None:
            print("状态: 已启动")
        else:
            print(f"退出码: {launched.return_code}")
        return launched.return_code if args.wait and launched.return_code is not None else 0
    if args.wait or args.timeout is not None or args.launch_args:
        parser.error("--wait、--timeout 和 --launch-arg 只能与 --run 一起使用")
    if args.gui or args.executable is None:
        from .ui import main as ui_main

        return ui_main(
            args.executable,
            recovery_options={
                "manifest": args.recovery_manifest,
                "work_dir": args.work_dir,
                "aplib_dll": args.aplib_dll,
                "backend": args.backend,
                "search_start": args.search_start,
                "search_count": args.search_count,
                "overwrite": args.force,
                **({"disc_profile": args.disc_profile} if args.disc_profile is not None else {}),
                **({"repair_profile": args.repair_profile} if args.repair_profile is not None else {}),
            },
        )

    target = args.executable
    if args.disc_profile is not None or args.repair_profile is not None:
        try:
            return _inspect_or_repair(target, args)
        except (OSError, ValueError, KeyError, TypeError) as failure:
            print(f"exerepair: {failure}", file=sys.stderr)
            return 2
    try:
        program = ContainerService().load(target)
    except OperationError as error:
        if not target.exists():
            print(error.message, file=sys.stderr)
            return 2
        try:
            return _inspect_or_repair(target, args)
        except (OSError, ValueError, KeyError, TypeError) as failure:
            print(f"exerepair: {failure}", file=sys.stderr)
            return 2

    _print_program(program)
    if args.inspect:
        return 0

    output = args.output or target.with_name(f"{target.stem}_crack{target.suffix}")
    result = ContainerService().extract_loaded(
        program,
        ExtractionOptions(output_exe=output),
    )
    if not result.success:
        print(f"提取失败: {result.last_error}", file=sys.stderr)
        return 2
    print(f"提取成功: {result.output_directory}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
