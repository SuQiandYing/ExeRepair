import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

import pytest


def source_entry(project, monkeypatch):
    spec = importlib.util.spec_from_file_location("source_entry", Path(__file__).parents[1] / "main.py")
    entry = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(entry)
    monkeypatch.setattr(entry, "__file__", str(project / "main.py"))
    monkeypatch.setattr(sys, "path", sys.path.copy())
    return entry


def test_missing_runtime_installs_once_and_continues_to_gui(tmp_path, monkeypatch):
    from exerepair import cli

    entry = source_entry(tmp_path, monkeypatch)
    calls = []

    def install(command, **options):
        calls.append(command)
        destination = Path(command[command.index("--target") + 1])
        destination.mkdir()
        (destination / "ready.txt").write_text("installed", encoding="utf-8")

    def open_gui(arguments):
        assert arguments == []
        assert (tmp_path / "runtime" / "ready.txt").read_text() == "installed"
        return 0

    monkeypatch.setattr(entry.subprocess, "run", install)
    monkeypatch.setattr(cli, "main", open_gui)
    assert entry.main([]) == 0
    assert entry.main([]) == 0
    assert len(calls) == 1
    assert calls[0][:4] == [sys.executable, "-m", "pip", "install"]
    assert not list(tmp_path.glob(".runtime-install-*"))


def test_failed_install_leaves_no_runtime_and_next_launch_retries(tmp_path, monkeypatch, capsys):
    entry = source_entry(tmp_path, monkeypatch)

    def fail(command, **options):
        destination = Path(command[command.index("--target") + 1])
        destination.mkdir()
        (destination / "partial.txt").touch()
        raise subprocess.CalledProcessError(1, command, output="download failed\n")

    monkeypatch.setattr(entry.subprocess, "run", fail)
    assert entry.main([]) == 2
    assert not (tmp_path / "runtime").exists()
    assert not list(tmp_path.glob(".runtime-install-*"))
    assert not (tmp_path / "runtime-install.log").exists()
    assert "download failed" in capsys.readouterr().err

    def retry(command, **options):
        Path(command[command.index("--target") + 1]).mkdir()

    monkeypatch.setattr(entry.subprocess, "run", retry)
    entry.prepare_source_runtime()
    assert (tmp_path / "runtime").is_dir()


def test_frozen_entry_does_not_install_source_dependencies(tmp_path, monkeypatch):
    from exerepair import cli

    entry = source_entry(tmp_path, monkeypatch)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(entry.subprocess, "run", lambda *args, **kwargs: pytest.fail("frozen install"))
    monkeypatch.setattr(cli, "main", lambda arguments: 0)
    assert entry.main([]) == 0
    assert not (tmp_path / "runtime").exists()


def test_main_loads_project_runtime_from_another_working_directory(tmp_path):
    project = tmp_path / "源码 空格"
    project.mkdir()
    shutil.copyfile(Path(__file__).parents[1] / "main.py", project / "main.py")
    runtime = project / "runtime"
    runtime.mkdir()
    (runtime / "local_dependency.py").write_text("VALUE = 'project-local'\n", encoding="utf-8")
    package = project / "exerepair"
    package.mkdir()
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "cli.py").write_text(
        "def main(arguments):\n"
        "    import local_dependency\n"
        "    assert local_dependency.VALUE == 'project-local'\n"
        "    assert arguments == ['--inspect', 'target.exe']\n"
        "    print('local runtime loaded')\n"
        "    return 0\n",
        encoding="utf-8",
    )
    result = subprocess.run(
        [sys.executable, "-S", str(project / "main.py"), "--inspect", "target.exe"],
        cwd=tmp_path, capture_output=True, text=True, timeout=15, check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "local runtime loaded"
