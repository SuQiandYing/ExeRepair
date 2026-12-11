"""Start the desktop tool in the existing project environment when available."""

import os
from pathlib import Path
import subprocess
import sys


def main():
    if sys.prefix == sys.base_prefix and not getattr(sys, "frozen", False):
        environment = Path(__file__).resolve().parent / ".venv"
        if os.name == "nt":
            name = "pythonw.exe" if Path(sys.executable).name.lower() == "pythonw.exe" else "python.exe"
            interpreter = environment / "Scripts" / name
        else:
            interpreter = environment / "bin" / "python"
        if (environment / "pyvenv.cfg").is_file() and interpreter.is_file():
            return subprocess.run(
                [str(interpreter), str(Path(__file__).resolve()), *sys.argv[1:]],
                check=False,
            ).returncode
    from exerepair.ui import main as ui_main

    return ui_main()


if __name__ == "__main__":
    raise SystemExit(main())
