from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys


def test_source_launcher_preserves_unicode_arguments_and_exit_status(tmp_path):
    source = tmp_path / "源码 含空格"
    package = source / "exerepair"
    package.mkdir(parents=True)
    (source / "main.py").write_bytes((Path(__file__).resolve().parents[1] / "main.py").read_bytes())
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "cli.py").write_text(
        "import json\n"
        "def main(arguments):\n"
        "    print(json.dumps({'arguments': arguments}))\n"
        "    return 7\n",
        encoding="utf-8",
    )
    # Dependency bootstrap is covered by test_source_entry. This subprocess
    # exercises the current CLI contract with an already prepared runtime.
    (source / "runtime").mkdir()
    arguments = ["参数 含空格", str(tmp_path / "输出 目录" / "result.exe")]
    result = subprocess.run(
        [sys._base_executable, str(source / "main.py"), *arguments],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 7, result.stderr
    observed = json.loads(result.stdout)
    assert observed["arguments"] == arguments
