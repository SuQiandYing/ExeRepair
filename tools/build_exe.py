"""Build GUI and console executables from one shared PyInstaller analysis."""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import subprocess
import sys
from pathlib import Path


def main(argv=None) -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="构建无需 Python 环境的 Windows 独立 EXE")
    parser.add_argument("--output", type=Path, default=root / "dist")
    parser.add_argument("--work-dir", type=Path, required=True, help="项目外的独立构建目录")
    args = parser.parse_args(argv)
    if os.name != "nt":
        parser.error("Windows EXE 必须在 Windows 上构建")
    output = args.output.resolve()
    work = args.work_dir.resolve()
    work.mkdir(parents=True, exist_ok=True)
    spec = work / "ExeRepair.spec"
    spec.write_text(
        "from PyInstaller.utils.hooks import collect_all, collect_data_files, collect_submodules\n"
        f"root = {str(root)!r}\n"
        "datas = collect_data_files('exerepair') + collect_data_files('tkinterdnd2')\n"
        "binaries = []\n"
        "hidden = collect_submodules('exerepair')\n"
        "for package in ('keystone', 'capstone', 'frida'):\n"
        "    package_data, package_binaries, package_hidden = collect_all(package)\n"
        "    datas += package_data\n"
        "    binaries += package_binaries\n"
        "    hidden += package_hidden\n"
        "a = Analysis([root + '/main.py'], pathex=[root], binaries=binaries, datas=datas,\n"
        "             hiddenimports=hidden, excludes=['pytest', 'unicorn', 'setuptools', 'pip'])\n"
        "pyz = PYZ(a.pure)\n"
        "for name, console in [('ExeRepair', False), ('ExeRepair-cli', True)]:\n"
        "    EXE(pyz, a.scripts, a.binaries, a.datas, [], name=name, console=console,\n"
        "        debug=False, strip=False, upx=False, disable_windowed_traceback=False)\n",
        encoding="utf-8",
    )
    completed = subprocess.run(
        [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
         "--distpath", str(output), "--workpath", str(work / "pyinstaller"), str(spec)],
        cwd=root, check=False,
    )
    if completed.returncode:
        return completed.returncode
    packages = sorted(f"{item.metadata['Name']}=={item.version}"
                      for item in importlib.metadata.distributions())
    (work / "build-environment.json").write_text(
        json.dumps({"python": sys.version, "executable": sys.executable,
                    "packages": packages}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"GUI: {output / 'ExeRepair.exe'}")
    print(f"CLI: {output / 'ExeRepair-cli.exe'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
