"""Build isolated source and wheel distributions with optional CUDA preparation."""

from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys


def main(argv=None) -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="构建 ExeRepair 源码包和 wheel")
    parser.add_argument("--output", type=Path, default=root / "dist")
    parser.add_argument(
        "--cuda", action="store_true", help="有兼容设备时先准备局部 CUDA 组件"
    )
    args = parser.parse_args(argv)
    if args.cuda:
        sys.path.insert(0, str(root))
        from exerepair.adapters.cuda_runtime import main as prepare

        if prepare([]) != 0:
            return 2
    completed = subprocess.run(
        [sys.executable, "-m", "build", "--outdir", str(args.output.resolve())],
        cwd=root,
        check=False,
    )
    return 0 if completed.returncode == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
