"""Shared entry point with project-local dependencies for source launches."""

import os
import subprocess
import sys
from multiprocessing import freeze_support
from pathlib import Path
from tempfile import TemporaryDirectory


def prepare_source_runtime():
    project = Path(__file__).resolve().parent
    runtime = project / "runtime"
    if not runtime.is_dir():
        if sys.stdout is not None:
            print("首次运行：正在安装项目依赖，请稍候……", flush=True)
        # Publish only a complete installation so a failed download can be retried.
        with TemporaryDirectory(prefix=".runtime-install-", dir=project) as temporary:
            dependencies = Path(temporary) / "packages"
            try:
                subprocess.run(
                    [sys.executable, "-m", "pip", "install", "--target", str(dependencies),
                     "--only-binary=:all:", "--no-compile", "--disable-pip-version-check",
                     "tkinterdnd2>=0.4,<0.5", "keystone-engine>=0.9.2,<0.10", "capstone>=5,<6"],
                    cwd=project, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, encoding="utf-8", errors="replace", check=True,
                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
                )
            except subprocess.CalledProcessError as error:
                detail = (error.stdout or "").strip()[-2000:]
                raise RuntimeError(
                    f"自动安装依赖失败，请检查网络后重新运行 main.py。\n{detail}"
                ) from error
            dependencies.replace(runtime)
    sys.path.insert(1, str(runtime))


def main(argv=None):
    if not getattr(sys, "frozen", False):
        try:
            prepare_source_runtime()
        except (OSError, RuntimeError) as error:
            if sys.stderr is not None:
                print(f"ExeRepair: {error}", file=sys.stderr)
            else:
                from tkinter import messagebox

                messagebox.showerror("ExeRepair", str(error))
            return 2

    from exerepair.cli import main as run

    arguments = list(sys.argv[1:] if argv is None else argv)
    if sys.stdout is None and "--gui" not in arguments:
        arguments.append("--gui")
    return run(arguments)


if __name__ == "__main__":
    freeze_support()
    raise SystemExit(main())
