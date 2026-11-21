"""Exclusive writes and staged publication of Enigma recovery artifacts."""

from __future__ import annotations

from collections.abc import Iterable
import os
from pathlib import Path
import shutil
import tempfile

from ..formats.enigma import EnigmaFormatError
from ..formats.evb import _safe_path


def write_new_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with path.open("xb") as stream:
            try:
                stream.write(data)
            except BaseException:
                stream.close()
                path.unlink()
                raise
    except FileExistsError:
        raise FileExistsError(f"Enigma output already exists: {path}") from None


def publish_files(destination: Path, files: Iterable[tuple[Path, bytes]]) -> None:
    if os.path.lexists(destination):
        raise FileExistsError(f"Enigma output directory already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(
        tempfile.mkdtemp(
            prefix=f".{destination.name}-", suffix=".tmp", dir=destination.parent
        )
    )
    try:
        paths: set[str] = set()
        for relative, data in files:
            relative = _safe_path(Path(), str(relative))
            if str(relative) == ".":
                raise EnigmaFormatError("empty Enigma output path")
            normalized = relative.as_posix().casefold()
            parents = [
                parent.as_posix().casefold()
                for parent in relative.parents
                if str(parent) != "."
            ]
            if (
                normalized in paths
                or any(parent in paths for parent in parents)
                or any(previous.startswith(normalized + "/") for previous in paths)
            ):
                raise EnigmaFormatError(
                    f"duplicate or conflicting Enigma output path: {relative}"
                )
            paths.add(normalized)
            write_new_file(stage / relative, data)
        if os.path.lexists(destination):
            raise FileExistsError(
                f"Enigma output directory already exists: {destination}"
            )
        stage.rename(destination)
    finally:
        if stage.exists():
            shutil.rmtree(stage)


__all__ = ["publish_files", "write_new_file"]
