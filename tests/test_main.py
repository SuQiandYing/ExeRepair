from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import venv

import pytest


@pytest.mark.parametrize("project_environment", [False, True], ids=["source-only", "local-environment"])
def test_source_launcher_handles_unicode_paths_and_selected_environment(tmp_path, project_environment):
    source = tmp_path / "源码 含空格"
    package = source / "exerepair"
    package.mkdir(parents=True)
    (source / "main.py").write_bytes((Path(__file__).resolve().parents[1] / "main.py").read_bytes())
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "ui.py").write_text(
        "import json, sys\n"
        "def main():\n"
        "    print(json.dumps({'prefix': sys.prefix, 'arguments': sys.argv[1:]}))\n"
        "    return 7\n",
        encoding="utf-8",
    )
    environment = source / ".venv"
    if project_environment:
        venv.EnvBuilder(with_pip=False).create(environment)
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
    assert (Path(observed["prefix"]).resolve() == environment.resolve()) is project_environment
    assert environment.exists() is project_environment
