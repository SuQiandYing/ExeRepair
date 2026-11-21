"""In-process application services for static section and resource recovery."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
from typing import Callable, Sequence

from ..adapters.enigma_output import publish_files, write_new_file
from ..formats.enigma import EnigmaFormatError, PEImage
from ..formats.enigma_unpack import (
    Configuration,
    EnigmaLayout,
    Recovered,
    StoredSection,
    parse_configuration,
    recover_sections,
    stored_sections,
)
from ..formats.evb import EVBFile, extract_evb


@dataclass(frozen=True, slots=True)
class EnigmaInspection:
    source_path: Path
    bitness: int
    image_base: int
    entry_rva: int
    section_count: int
    metadata_rva: int | None
    configuration: Configuration | None


@dataclass(frozen=True, slots=True)
class EnigmaRecoveryResult:
    source_path: Path
    salt: int | None
    stored_sections: tuple[StoredSection, ...]
    recovered_sections: tuple[Recovered, ...]
    evb_files: tuple[EVBFile, ...]
    output_directory: Path | None
    executable: bytes | None = None
    output_executable: Path | None = None


@dataclass(frozen=True, slots=True)
class EnigmaNativeCode:
    architecture: str
    source_rva: int
    image_base: int
    rva: int
    code: bytes
    assembly: str
    relocations: tuple[int, ...] = ()
    entries: tuple[tuple[int, int], ...] = ()
    blocks: int = 0


class EnigmaService:
    """Analyze input bytes without invoking a target or a helper executable."""

    def inspect(
        self,
        target: str | Path,
        *,
        metadata_rva: int | None = None,
        loader: bytes | None = None,
        layout: EnigmaLayout | object | Sequence[tuple[int, int]] | None = None,
    ) -> EnigmaInspection:
        source = Path(target).expanduser().resolve(strict=True)
        image = source.read_bytes()
        return self._inspect_image(
            source, image, metadata_rva=metadata_rva, loader=loader, layout=layout
        )

    def _inspect_image(
        self,
        source: Path,
        image: bytes,
        *,
        metadata_rva: int | None,
        loader: bytes | None,
        layout: EnigmaLayout | object | Sequence[tuple[int, int]] | None,
    ) -> EnigmaInspection:
        pe = PEImage.parse(image)
        if metadata_rva is None:
            from ..formats.enigma_static import analyze_entry

            context = analyze_entry(image, pe)
            metadata_rva = context.metadata_rva
            if loader is None:
                loader = context.loader
        if loader is not None and PEImage.parse(loader).bitness != pe.bitness:
            raise EnigmaFormatError("Loader architecture differs from the input")
        if loader is not None and layout is None:
            layout = self.loader_layout(loader)
        configuration = parse_configuration(
            image, pe, metadata_rva, loader=loader, layout=layout
        )
        return EnigmaInspection(
            source,
            pe.bitness,
            pe.image_base,
            pe.entry_rva,
            len(pe.sections),
            metadata_rva,
            configuration,
        )

    def recover(
        self,
        target: str | Path,
        *,
        metadata_rva: int | None = None,
        salt: int | None = None,
        backend: str = "auto",
        search_start: int = 0,
        search_count: int = 1 << 32,
        loader: bytes | None = None,
        layout: EnigmaLayout | object | Sequence[tuple[int, int]] | None = None,
        output_directory: str | Path | None = None,
        progress: Callable[[str], None] | None = None,
    ) -> EnigmaRecoveryResult:
        report = progress or (lambda _message: None)
        if salt is not None and not 0 <= salt < 1 << 32:
            raise ValueError("section salt must be a 32-bit unsigned value")
        if (
            not 0 <= search_start < 1 << 32
            or not 0 < search_count <= (1 << 32) - search_start
        ):
            raise ValueError("invalid 32-bit salt search range")
        if backend not in ("auto", "cpu", "opencl", "cuda", "wgpu"):
            raise ValueError("unsupported Enigma search backend")
        destination = (
            Path(output_directory).expanduser().absolute()
            if output_directory is not None
            else None
        )
        if destination is not None and os.path.lexists(destination):
            raise FileExistsError(
                f"Enigma output directory already exists: {destination}"
            )
        source = Path(target).expanduser().resolve(strict=True)
        image = source.read_bytes()
        inspection = self._inspect_image(
            source, image, metadata_rva=metadata_rva, loader=loader, layout=layout
        )
        pe = PEImage.parse(image)
        configuration = inspection.configuration
        assert configuration is not None
        sections = stored_sections(image, pe, configuration)
        report(f"已解析配置：{len(configuration.descriptors)} 个描述符")
        if salt is None:
            from ..adapters.enigma_search import search_salt

            salt = search_salt(
                sections,
                start=search_start,
                count=search_count,
                backend=backend,
                progress=lambda checked, total, name: report(
                    f"{name} 已检查 {checked:,}/{total:,} 个盐候选"
                ),
            )
        recovered = recover_sections(sections, salt)
        files = (
            extract_evb(image, pe, configuration.context)
            if configuration.context is not None
            else ()
        )
        if not files:
            report("WARNING: EVB status unconfirmed")
        executable = None
        if configuration.layout is not None and configuration.layout.complete:
            from ..formats.enigma_rebuild import rebuild

            executable = rebuild(image, configuration, recovered)
        else:
            report(
                "WARNING: section recovery only; complete verified layout is required for executable rebuilding"
            )
        if destination is not None:
            outputs = (
                [(Path(source.name), executable)] if executable is not None else []
            )
            outputs.extend(
                (
                    Path("sections") / f"section-{index:03d}-{item.rva:08x}.bin",
                    item.bytes,
                )
                for index, item in enumerate(recovered)
            )
            outputs.extend((item.path, item.data) for item in files)
            publish_files(destination, outputs)
            report(f"已写出 {len(recovered)} 个恢复节和 {len(files)} 个资源文件")
        return EnigmaRecoveryResult(
            source,
            salt,
            sections,
            recovered,
            files,
            destination,
            executable,
            destination / source.name
            if executable is not None and destination is not None
            else None,
        )

    def loader_layout(self, loader: bytes) -> EnigmaLayout:
        from ..formats.enigma_loader import loader_layout

        return loader_layout(loader)

    def inspect_pe(self, target: str | Path) -> dict:
        from ..formats.pe_rebuild import checksum, imported_names

        image = Path(target).expanduser().resolve(strict=True).read_bytes()
        pe = PEImage.parse(image)
        return {
            "bitness": pe.bitness,
            "image_base": pe.image_base,
            "entry_rva": pe.entry_rva,
            "checksum": checksum(image),
            "imported_names": imported_names(image, pe),
        }

    def extract_runtime(
        self, target: str | Path, *, output: str | Path | None = None
    ) -> bytes:
        from ..formats.enigma_static import extract_runtime

        runtime = extract_runtime(
            Path(target).expanduser().resolve(strict=True).read_bytes()
        )
        if output is not None:
            write_new_file(Path(output).expanduser().absolute(), runtime)
        return runtime

    def scan(self, target: str | Path) -> tuple[int, ...]:
        from ..formats.enigma_loader import scan_entries

        return scan_entries(Path(target).expanduser().resolve(strict=True).read_bytes())

    def devirtualize(
        self, target: str | Path, rva: int, *, output: str | Path | None = None
    ) -> EnigmaNativeCode:
        if not 0 <= rva < 1 << 32:
            raise ValueError("VM entry RVA must be a 32-bit unsigned value")
        from ..formats.enigma_codegen import generate
        from ..formats.enigma_vm import Profile, compile_graphs

        source = Path(target).expanduser().resolve(strict=True)
        image = source.read_bytes()
        pe = PEImage.parse(image)
        profile = Profile.parse(image)
        output_rva = (max(profile.entries + (pe.size_of_image,)) + 0x1000) & ~0xFFF
        if profile.base + output_rva >= 1 << pe.bitness:
            raise EnigmaFormatError(
                "Native output address exceeds the architecture width"
            )
        program = generate(compile_graphs(profile, (rva,)), profile.base, output_rva)
        if output is not None:
            destination = Path(output).expanduser().absolute()
            data = (
                program.code
                if destination.suffix.casefold() == ".bin"
                else program.assembly.encode("utf-8")
            )
            write_new_file(destination, data)
        return EnigmaNativeCode(
            "x64" if pe.bitness == 64 else "x86",
            rva,
            profile.base,
            program.rva,
            program.code,
            program.assembly,
            program.relocations,
            tuple(
                sorted(
                    (start[1], target)
                    for start, target in program.entries.items()
                    if start[0] == "function"
                )
            ),
            program.blocks,
        )


__all__ = [
    "EnigmaInspection",
    "EnigmaNativeCode",
    "EnigmaRecoveryResult",
    "EnigmaService",
]
