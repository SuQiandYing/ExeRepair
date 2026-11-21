from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import tarfile
import zipfile

import pytest

from exerepair.adapters import cuda_runtime as cuda


class Response(io.BytesIO):
    def geturl(self):
        return cuda._ORIGIN


def official_packages(monkeypatch):
    members = {
        "cuda_nvrtc": {
            "bin/nvrtc64_120_0.dll": b"compiler",
            "bin/nvrtc-builtins64_129.dll": b"builtins",
        },
        "cuda_cudart": {"include/cuda_runtime.h": b"runtime header"},
        "cuda_nvcc": {
            "include/crt/host_config.h": b"host header",
            "bin/nvcc.exe": b"excluded compiler executable",
        },
        "cuda_cccl": {"include/cuda/std/utility": b"standard header"},
    }
    target = "windows-x86_64"
    metadata = {}
    files = {}
    for name, contents in members.items():
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for path, data in {**contents, "LICENSE": name.encode()}.items():
                archive.writestr(f"{name}/{path}", data)
        data = buffer.getvalue()
        relative = f"{name}/{name}.zip"
        metadata[name] = {
            target: {
                "relative_path": relative,
                "sha256": hashlib.sha256(data).hexdigest(),
                "size": len(data),
            }
        }
        files[relative] = data
    files["redistrib_12.9.2.json"] = json.dumps(metadata).encode()
    files[""] = b"redistrib_12.9.2.json redistrib_13.1.0.json"
    requests = []

    def open_url(url, timeout):
        assert timeout == 20
        relative = url.removeprefix(cuda._ORIGIN)
        requests.append(relative)
        return Response(files[relative])

    monkeypatch.setattr(cuda, "urlopen", open_url)
    monkeypatch.setattr(cuda, "cuda_platform", lambda: target)
    monkeypatch.setattr(cuda, "driver_limit", lambda: (12, 9))
    return files, requests


def test_cuda_release_selection_respects_driver_and_compiler_abi():
    index = "redistrib_12.1.0.json redistrib_12.9.1.json redistrib_12.9.12.json redistrib_13.4.0.json"
    assert cuda.select_release(index, (12, 1)) == "12.1.0"
    assert cuda.select_release(index, (13, 4)) == "12.9.12"
    with pytest.raises(ValueError, match="compatible"):
        cuda.select_release(index, (11, 8))


def test_preparation_without_a_supported_device_has_no_filesystem_effects(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(cuda, "driver_limit", lambda: None)
    output = tmp_path / "runtime"
    assert cuda.prepare_cuda(output) is None
    assert not output.exists()


def test_local_cuda_components_are_verified_reused_and_licensed(tmp_path, monkeypatch):
    _, requests = official_packages(monkeypatch)
    base = tmp_path / "runtime"
    runtime = cuda.prepare_cuda(base)
    assert runtime.release == "12.9.2"
    assert runtime.libraries.joinpath("nvrtc64_120_0.dll").read_bytes() == b"compiler"
    assert (
        runtime.root.joinpath("include", "crt", "host_config.h").read_bytes()
        == b"host header"
    )
    assert runtime.includes[-1] == runtime.root / "include" / "cccl"
    assert not list(runtime.root.rglob("nvcc.exe"))
    assert len(list(runtime.root.joinpath("licenses").rglob("LICENSE"))) == 4
    manifest = json.loads(runtime.root.joinpath("manifest.json").read_text())
    assert all(
        cuda._sha256(runtime.root / path) == digest
        for path, digest in manifest["files"].items()
    )
    calls = len(requests)
    assert cuda.prepare_cuda(base) == runtime
    assert len(requests) == calls
    monkeypatch.setenv("EXEREPAIR_CUDA_RUNTIME", str(runtime.root))
    assert cuda.available_runtime() == runtime
    runtime.libraries.joinpath("nvrtc64_120_0.dll").write_bytes(b"corrupt")
    with pytest.raises(RuntimeError, match="verification"):
        cuda.available_runtime()
    restored = cuda.prepare_cuda(base)
    assert restored.libraries.joinpath("nvrtc64_120_0.dll").read_bytes() == b"compiler"
    assert not list(base.glob(".cuda-*"))


def test_incorrect_official_archive_hash_never_publishes_runtime(tmp_path, monkeypatch):
    files, _ = official_packages(monkeypatch)
    files["cuda_nvrtc/cuda_nvrtc.zip"] = bytes(len(files["cuda_nvrtc/cuda_nvrtc.zip"]))
    base = tmp_path / "runtime"
    with pytest.raises(ValueError, match="SHA-256"):
        cuda.prepare_cuda(base)
    assert not list(base.glob("cuda-*"))
    assert not list(base.glob(".cuda-*"))
    assert not list(base.rglob("*.part"))


@pytest.mark.parametrize(
    "name",
    [
        "../escape",
        "/absolute",
        "root/../escape",
        "root\\escape",
        "root/C:escape",
        "root/NUL.dll",
        "root/file.",
        "root/file ",
        "root/fi*le",
    ],
)
def test_cuda_archives_reject_unsafe_paths(name):
    with pytest.raises(ValueError, match="Unsafe"):
        cuda._destination("cuda_nvrtc", name)


def test_linux_cuda_library_aliases_resolve_inside_the_archive(tmp_path):
    archive = tmp_path / "compiler.tar.xz"
    with tarfile.open(archive, "w:xz") as package:
        raw = b"verified library"
        file = tarfile.TarInfo("compiler/lib/libnvrtc.so.12.9")
        file.size = len(raw)
        package.addfile(file, io.BytesIO(raw))
        for name, destination in (
            ("libnvrtc.so", "libnvrtc.so.12"),
            ("libnvrtc.so.12", "libnvrtc.so.12.9"),
        ):
            link = tarfile.TarInfo(f"compiler/lib/{name}")
            link.type, link.linkname = tarfile.SYMTYPE, destination
            package.addfile(link)
    stage = tmp_path / "stage"
    stage.mkdir()
    cuda._extract("cuda_nvrtc", archive, stage)
    for name in ("libnvrtc.so", "libnvrtc.so.12", "libnvrtc.so.12.9"):
        assert stage.joinpath("lib", name).read_bytes() == b"verified library"


@pytest.mark.parametrize("target", ["windows-x86_64", "linux-x86_64"])
def test_prepared_compiler_is_loaded_by_absolute_path_before_cupy(
    tmp_path, monkeypatch, target
):
    runtime = cuda.CudaRuntime(tmp_path, "12.9.2", target)
    runtime.libraries.mkdir()
    linux = target.startswith("linux-")
    files = (
        ("libnvrtc-builtins.so.12.9", "libnvrtc.so.12")
        if linux
        else ("nvrtc-builtins64_129.dll", "nvrtc64_120_0.dll")
    )
    for name in files:
        runtime.libraries.joinpath(name).write_bytes(b"library")
    loaded = []

    def library(path, *, mode=None):
        assert mode == (cuda.ctypes.RTLD_GLOBAL if linux else None)
        assert Path(path).is_absolute()
        loaded.append(Path(path).name)
        return Path(path)

    monkeypatch.setattr(
        cuda.ctypes, "CDLL" if linux else "WinDLL", library, raising=False
    )
    assert tuple(path.name for path in runtime.load_libraries()) == files
    assert loaded == list(files)


def test_failed_cuda_publication_restores_the_previous_directory(tmp_path, monkeypatch):
    official_packages(monkeypatch)
    base = tmp_path / "runtime"
    runtime = cuda.prepare_cuda(base)
    library = runtime.libraries / "nvrtc64_120_0.dll"
    library.write_bytes(b"previous bytes")
    rename = Path.rename

    def fail_publication(path, target):
        if path.name.startswith(".cuda-") and not path.name.endswith(".old"):
            raise PermissionError("publication blocked")
        return rename(path, target)

    monkeypatch.setattr(Path, "rename", fail_publication)
    with pytest.raises(PermissionError, match="publication"):
        cuda.prepare_cuda(base)
    assert library.read_bytes() == b"previous bytes"
    assert not list(base.glob(".cuda-*"))
