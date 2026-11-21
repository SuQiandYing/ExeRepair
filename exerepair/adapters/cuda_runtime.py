"""Prepare verified CUDA compiler components inside a local environment."""

from __future__ import annotations

import argparse
import ctypes
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import stat
import sys
import tarfile
import tempfile
from typing import Callable
from urllib.parse import urlparse
from urllib.request import urlopen
import uuid
import zipfile


_ORIGIN = "https://developer.download.nvidia.com/compute/cuda/redist/"
_ABI_LIMIT = (12, 9)


@dataclass(frozen=True, slots=True)
class CudaRuntime:
    root: Path
    release: str
    platform: str

    @property
    def libraries(self) -> Path:
        return self.root / ("lib" if self.platform.startswith("linux-") else "bin")

    @property
    def includes(self) -> tuple[Path, ...]:
        return tuple(
            path
            for path in (self.root / "include", self.root / "include" / "cccl")
            if path.is_dir()
        )

    def load_libraries(self) -> tuple[ctypes.CDLL, ...]:
        linux = self.platform.startswith("linux-")
        if linux:
            builtins = sorted(self.libraries.glob("libnvrtc-builtins.so*"))
            compiler = self.libraries / "libnvrtc.so.12"
        elif self.platform == "windows-x86_64":
            builtins = sorted(self.libraries.glob("nvrtc-builtins*.dll"))
            compiler = self.libraries / "nvrtc64_120_0.dll"
        else:
            return ()
        if not builtins or not compiler.is_file():
            raise RuntimeError("Prepared CUDA compiler libraries are incomplete")
        # Loading by absolute path also supports processes started without a toolkit path.
        return tuple(
            ctypes.CDLL(str(path), mode=ctypes.RTLD_GLOBAL)
            if linux
            else ctypes.WinDLL(str(path))
            for path in (builtins[0], compiler)
        )


def runtime_base() -> Path:
    if sys.prefix != sys.base_prefix:
        return Path(sys.prefix) / "exerepair-runtime" / "cuda"
    return Path.cwd() / ".exerepair" / "cuda"


def cuda_platform() -> str | None:
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        return None
    machine = platform.machine().casefold()
    if os.name == "nt" and machine in ("amd64", "x86_64"):
        return "windows-x86_64"
    if sys.platform.startswith("linux"):
        return {
            "x86_64": "linux-x86_64",
            "amd64": "linux-x86_64",
            "aarch64": "linux-sbsa",
            "arm64": "linux-sbsa",
        }.get(machine)
    return None


def driver_limit() -> tuple[int, int] | None:
    try:
        if os.name == "nt":
            driver = (
                Path(os.environ.get("SystemRoot", r"C:\Windows"))
                / "System32"
                / "nvcuda.dll"
            )
            library = ctypes.WinDLL(str(driver))
        else:
            library = ctypes.CDLL("libcuda.so.1")
        library.cuInit.argtypes = [ctypes.c_uint]
        library.cuDeviceGetCount.argtypes = [ctypes.POINTER(ctypes.c_int)]
        library.cuDriverGetVersion.argtypes = [ctypes.POINTER(ctypes.c_int)]
        count, version = ctypes.c_int(), ctypes.c_int()
        if (
            library.cuInit(0)
            or library.cuDeviceGetCount(ctypes.byref(count))
            or count.value < 1
            or library.cuDriverGetVersion(ctypes.byref(version))
        ):
            return None
        return min((version.value // 1000, version.value % 1000 // 10), _ABI_LIMIT)
    except (OSError, AttributeError):
        return None


def _version(release: str) -> tuple[int, int, int]:
    if not isinstance(release, str) or re.fullmatch(r"\d+\.\d+\.\d+", release) is None:
        raise ValueError("CUDA release must use major.minor.patch")
    return tuple(int(part) for part in release.split("."))


def select_release(index: str, limit: tuple[int, int]) -> str:
    candidates = set(re.findall(r"redistrib_(\d+\.\d+\.\d+)\.json", index))
    candidates = [
        release
        for release in candidates
        if (12, 0) <= _version(release)[:2] <= min(limit, _ABI_LIMIT)
    ]
    if not candidates:
        raise ValueError("No compatible CUDA redistributable is listed")
    return max(candidates, key=_version)


def _relative(name: str) -> PurePosixPath:
    if (
        not isinstance(name, str)
        or not name
        or any(character in name for character in '\\:\x00<>"|?*')
        or name.startswith("/")
    ):
        raise ValueError("Unsafe CUDA component path")
    parts = name.split("/")
    if any(
        not part or part in (".", "..") or part.endswith((".", " ")) for part in parts
    ):
        raise ValueError("Unsafe CUDA component path")
    if any(
        re.fullmatch(r"(?i:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?", part)
        for part in parts
    ):
        raise ValueError("Unsafe CUDA component path")
    return PurePosixPath(*parts)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _read_url(relative: str, maximum: int = 8 << 20) -> bytes:
    path = "" if not relative else _relative(relative).as_posix()
    with urlopen(_ORIGIN + path, timeout=20) as response:
        if urlparse(response.geturl()).hostname != "developer.download.nvidia.com":
            raise ValueError("CUDA download redirected outside its official host")
        data = response.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError("CUDA index or manifest exceeds its format bound")
    return data


def _download(relative: str, target: Path, expected: str, size: int) -> None:
    partial = target.with_name(f".{target.name}-{uuid.uuid4().hex}.part")
    try:
        digest = hashlib.sha256()
        received = 0
        with (
            urlopen(_ORIGIN + _relative(relative).as_posix(), timeout=20) as response,
            partial.open("xb") as output,
        ):
            if urlparse(response.geturl()).hostname != "developer.download.nvidia.com":
                raise ValueError("CUDA download redirected outside its official host")
            for block in iter(lambda: response.read(1024 * 1024), b""):
                received += len(block)
                if received > size:
                    raise ValueError("CUDA archive exceeds its manifest size")
                digest.update(block)
                output.write(block)
        if received != size or digest.hexdigest() != expected:
            raise ValueError("CUDA archive SHA-256 or size verification failed")
        os.replace(partial, target)
    finally:
        partial.unlink(missing_ok=True)


def _package(cache: Path, metadata: dict, report: Callable[[str], None]) -> Path:
    relative = _relative(metadata["relative_path"])
    expected = metadata["sha256"].lower()
    size = int(metadata["size"])
    if re.fullmatch(r"[0-9a-f]{64}", expected) is None or size <= 0:
        raise ValueError("Invalid CUDA archive digest or size")
    target = cache / relative.name
    if (
        target.is_file()
        and target.stat().st_size == size
        and _sha256(target) == expected
    ):
        return target
    report(f"下载并校验 {relative.name} ({size / (1 << 20):.1f} MiB)")
    _download(relative.as_posix(), target, expected, size)
    return target


def _destination(component: str, name: str) -> PurePosixPath | None:
    path = _relative(name)
    if len(path.parts) < 2:
        return None
    relative = PurePosixPath(*path.parts[1:])
    if relative.name.upper().startswith(("LICENSE", "EULA")):
        return PurePosixPath("licenses", component, *relative.parts)
    if relative.parts[0] == "include":
        if component in ("cccl", "cuda_cccl"):
            return PurePosixPath("include", "cccl", *relative.parts[1:])
        return relative
    if (
        component == "cuda_nvrtc"
        and "nvrtc" in relative.name
        and (relative.name.endswith(".dll") or ".so" in relative.name)
    ):
        return PurePosixPath("lib" if ".so" in relative.name else "bin", relative.name)
    return None


def _extract(component: str, archive: Path, stage: Path) -> None:
    aliases = []
    destinations = {}

    def write(name, stream):
        relative = _destination(component, name)
        if relative is None:
            return
        target = stage.joinpath(*relative.parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as output:
            shutil.copyfileobj(stream, output)
        destinations[_relative(name)] = target

    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as package:
            for entry in package.infolist():
                _relative(entry.filename.rstrip("/"))
                if entry.is_dir():
                    continue
                if stat.S_ISLNK(entry.external_attr >> 16):
                    raise ValueError("CUDA ZIP contains a symbolic link")
                with package.open(entry) as stream:
                    write(entry.filename, stream)
    elif archive.name.endswith(".tar.xz"):
        with tarfile.open(archive, "r:xz") as package:
            for entry in package:
                path = _relative(entry.name.rstrip("/"))
                if entry.isdir():
                    continue
                relative = _destination(component, entry.name)
                if entry.issym():
                    link = _relative(entry.linkname)
                    if relative is not None:
                        aliases.append(
                            (path, stage.joinpath(*relative.parts), path.parent / link)
                        )
                elif entry.isfile():
                    with package.extractfile(entry) as stream:
                        write(entry.name, stream)
                elif relative is not None:
                    raise ValueError("Unsupported CUDA archive entry type")
        while aliases:
            pending = []
            for alias, target, source in aliases:
                original = destinations.get(source)
                if original is None:
                    pending.append((alias, target, source))
                    continue
                os.link(original, target)
                destinations[alias] = target
            if len(pending) == len(aliases):
                raise ValueError(
                    "CUDA library alias does not resolve inside its archive"
                )
            aliases = pending
    else:
        raise ValueError("Unsupported CUDA archive format")


def _required(root: Path) -> bool:
    libraries = [
        path for folder in ("bin", "lib") for path in (root / folder).glob("*nvrtc*")
    ]
    return (
        (root / "include" / "cuda_runtime.h").is_file()
        and (root / "include" / "crt" / "host_config.h").is_file()
        and any("builtins" in path.name for path in libraries)
        and any("builtins" not in path.name for path in libraries)
    )


def _installed(root: Path, limit: tuple[int, int], target: str) -> CudaRuntime | None:
    try:
        metadata = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        release = metadata["release"]
        if (
            metadata["layout"] != 1
            or metadata["platform"] != target
            or not (12, 0) <= _version(release)[:2] <= limit
            or not metadata["files"]
            or not _required(root)
        ):
            return None
        for name, digest in metadata["files"].items():
            path = root.joinpath(*_relative(name).parts)
            if path.is_symlink() or not path.is_file() or _sha256(path) != digest:
                return None
        return CudaRuntime(root, release, target)
    except (OSError, KeyError, TypeError, ValueError):
        return None


def _roots(base: Path) -> list[Path]:
    found = []
    for path in base.glob("cuda-*"):
        try:
            version = _version(path.name[5:])
        except ValueError:
            continue
        found.append((version, path))
    return [path for _, path in sorted(found, reverse=True)]


def available_runtime() -> CudaRuntime | None:
    target = cuda_platform()
    if target is None:
        return None
    configured = os.environ.get("EXEREPAIR_CUDA_RUNTIME")
    base = (
        Path(configured).expanduser().resolve()
        if configured
        else runtime_base().resolve()
    )
    roots = [base] if (base / "manifest.json").is_file() else _roots(base)
    for root in roots:
        runtime = _installed(root, _ABI_LIMIT, target)
        if runtime is not None:
            return runtime
    if configured:
        raise RuntimeError("Configured CUDA components failed verification")
    return None


def _remove_owned(path: Path, parent: Path) -> None:
    if path.resolve().parent != parent.resolve() or not path.name.startswith(
        (".cuda-", "cuda-")
    ):
        raise ValueError("CUDA cleanup target is outside its local directory")
    shutil.rmtree(path)


def prepare_cuda(
    destination: str | Path | None = None,
    *,
    release: str | None = None,
    refresh: bool = False,
    progress: Callable[[str], None] | None = None,
) -> CudaRuntime | None:
    report = progress or (lambda _message: None)
    target, limit = cuda_platform(), driver_limit()
    if target is None or limit is None or limit < (12, 0):
        return None
    base = (
        Path(destination).expanduser().resolve()
        if destination is not None
        else runtime_base().resolve()
    )
    if release is None and not refresh:
        for root in _roots(base):
            runtime = _installed(root, limit, target)
            if runtime is not None:
                return runtime
    if release is None:
        release = select_release(_read_url("").decode("utf-8"), limit)
    elif not (12, 0) <= _version(release)[:2] <= limit:
        raise ValueError(
            "Requested CUDA release exceeds the supported driver or compiler ABI"
        )
    root = base / f"cuda-{release}"
    runtime = _installed(root, limit, target)
    if runtime is not None:
        return runtime
    metadata_bytes = _read_url(f"redistrib_{release}.json")
    metadata = json.loads(metadata_bytes)
    cccl = "cccl" if "cccl" in metadata else "cuda_cccl"
    crt = "cuda_crt" if "cuda_crt" in metadata else "cuda_nvcc"
    components = ("cuda_nvrtc", "cuda_cudart", crt, cccl)
    base.mkdir(parents=True, exist_ok=True)
    cache = base / "archives"
    cache.mkdir(exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".cuda-", dir=base)).resolve()
    backup = None
    try:
        packages = {}
        for component in components:
            package = metadata[component][target]
            archive = _package(cache, package, report)
            _extract(component, archive, stage)
            packages[component] = {
                "relative_path": package["relative_path"],
                "sha256": package["sha256"],
                "size": int(package["size"]),
            }
        if not _required(stage):
            raise ValueError(
                "Prepared CUDA components are missing compiler libraries or runtime headers"
            )
        files = {
            path.relative_to(stage).as_posix(): _sha256(path)
            for path in sorted(stage.rglob("*"))
            if path.is_file()
        }
        manifest = {
            "layout": 1,
            "release": release,
            "platform": target,
            "driver_limit": limit,
            "manifest_sha256": hashlib.sha256(metadata_bytes).hexdigest(),
            "components": packages,
            "files": files,
        }
        with (stage / "manifest.json").open("x", encoding="utf-8") as stream:
            json.dump(manifest, stream, ensure_ascii=True, indent=2)
            stream.write("\n")
        if root.exists():
            if not (root / "manifest.json").is_file():
                raise FileExistsError(
                    "CUDA destination contains unrecognized existing files"
                )
            backup = base / f".cuda-{release}-{uuid.uuid4().hex}.old"
            root.rename(backup)
        try:
            stage.rename(root)
        except BaseException:
            if backup is not None:
                backup.rename(root)
                backup = None
            raise
        if backup is not None:
            _remove_owned(backup, base)
        report(f"已准备 CUDA {release}：{root}")
        return CudaRuntime(root, release, target)
    finally:
        if stage.exists():
            _remove_owned(stage, base)


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(
        description="Prepare verified local CUDA compiler components when a compatible GPU is present"
    )
    parser.add_argument("--output", type=Path)
    parser.add_argument("--release")
    parser.add_argument("--refresh", action="store_true")
    args = parser.parse_args(argv)
    try:
        runtime = prepare_cuda(
            args.output,
            release=args.release,
            refresh=args.refresh,
            progress=lambda message: print(message, file=sys.stderr, flush=True),
        )
        print(
            json.dumps(
                {
                    "status": "prepared",
                    "release": runtime.release,
                    "platform": runtime.platform,
                    "root": str(runtime.root),
                }
                if runtime is not None
                else {"status": "skipped", "reason": "no compatible local CUDA device"}
            )
        )
        return 0
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        zipfile.BadZipFile,
        tarfile.TarError,
    ) as error:
        print(f"CUDA preparation failed: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
