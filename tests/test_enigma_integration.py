from __future__ import annotations

from dataclasses import replace
from hashlib import md5
import json
from pathlib import Path
import struct

import pytest

from exerepair.adapters.enigma_output import publish_files
from exerepair.adapters.enigma_search import search_salt
from exerepair.application.enigma import EnigmaNativeCode, EnigmaService
from exerepair.cli import main
from exerepair.formats.enigma import EnigmaFormatError, PEImage
from exerepair.formats.enigma_common import crc32, decipher, expanded_size, section_key
from exerepair.formats.enigma_unpack import Descriptor, EnigmaLayout, StoredSection
from tests.test_enigma_recovery import _configured_pe_fixture, literal_stream


def _bootstrap_pe(bitness: int) -> bytes:
    original, _, _ = _configured_pe_fixture()
    image = bytearray(original)
    if bitness == 64:
        table = bytes(image[0x178:0x1C8])
        image[0x178:0x1D8] = bytes(0x60)
        image[0x188:0x1D8] = table
        struct.pack_into("<H", image, 0x84, 0x8664)
        struct.pack_into("<H", image, 0x94, 0xF0)
        struct.pack_into("<H", image, 0x98, 0x20B)
        struct.pack_into("<Q", image, 0x98 + 24, 0x140000000)
        arguments = bytes.fromhex("4881c4200000004989e149c7c0402000004889eac3")
    else:
        arguments = bytes.fromhex("5464ff35000000006840200000c3")
    struct.pack_into("<I", image, 0x98 + 16, 0x2000)
    image[0x800:0x802] = b"\xeb\x1e"
    image[0x802 : 0x802 + len(arguments)] = arguments
    image[0x820 : 0x820 + len(arguments)] = arguments
    return bytes(image)


def _with_context(tail: bytes) -> bytes:
    raw, _, _ = _configured_pe_fixture()
    image = bytearray(raw)
    # Re-encode the valid fixture's metadata with a serialized context suffix.
    from exerepair.formats.enigma_unpack import parse_configuration

    configuration = parse_configuration(raw, PEImage.parse(raw), 0x2040)
    descriptor = configuration.descriptors[0]
    plain = bytearray(116)
    struct.pack_into("<I", plain, 24, 1)
    plain[28] = 1
    struct.pack_into(
        "<III",
        plain,
        36,
        descriptor.packed_size,
        descriptor.expanded_size,
        descriptor.rva,
    )
    plain[48:64] = descriptor.seed
    struct.pack_into("<I", plain, 64, descriptor.characteristics)
    struct.pack_into("<I", plain, 88, descriptor.crc32)
    plain.extend(tail)
    plain[:16] = md5(plain[16:]).digest()
    cipher = decipher(literal_stream(plain), md5(image[0x400:0x800]).digest())
    struct.pack_into("<III", image, 0x840, 1, len(cipher), len(plain))
    image[0x84C:0x85C] = md5(cipher).digest()
    image[0x85C : 0x85C + len(cipher)] = cipher
    return bytes(image)


@pytest.mark.parametrize("bitness", [32, 64])
def test_auto_bootstrap_follows_reached_code_and_does_not_execute_input(
    tmp_path, bitness, monkeypatch
):
    import subprocess

    def unexpected_process(*args, **kwargs):
        pytest.fail("static inspection must not create a child process")

    monkeypatch.setattr(subprocess, "Popen", unexpected_process)
    source = tmp_path / "static-only.exe"
    original = _bootstrap_pe(bitness)
    source.write_bytes(original)
    inspection = EnigmaService().inspect(source)
    assert inspection.bitness == bitness
    assert inspection.metadata_rva == 0x2040
    assert inspection.configuration.descriptors[0].rva == 0x1000
    assert source.read_bytes() == original


@pytest.mark.parametrize("salt", [0, 11, 0xFFFFFFFF])
def test_bounded_search_includes_both_uint32_endpoints(salt):
    seed = bytes(range(16))
    payload = b"complete section verification"
    descriptor = Descriptor(
        0, True, 8, len(payload), len(payload), 0x1000, 0x60000020, seed, crc32(payload)
    )
    section = StoredSection(descriptor, decipher(payload, section_key(seed, salt)))
    assert search_salt((section,), backend="cpu", start=salt, count=1) == salt
    bad = StoredSection(
        replace(descriptor, index=1), decipher(payload, section_key(seed, salt ^ 1))
    )
    with pytest.raises(EnigmaFormatError, match="no salt passed"):
        search_salt((section, bad), backend="cpu", start=salt, count=1)


def test_pe_inspection_and_checksum_ignore_checksum_field(tmp_path):
    image, _, _ = _configured_pe_fixture()
    source = tmp_path / "plain.exe"
    source.write_bytes(image)
    service = EnigmaService()
    first = service.inspect_pe(source)
    changed = bytearray(image)
    struct.pack_into("<I", changed, 0x98 + 64, 0xABCDEF01)
    source.write_bytes(changed)
    second = service.inspect_pe(source)
    assert first == second
    assert first["bitness"] == 32 and first["checksum"] > 0
    assert first["imported_names"] == {}


def test_section_recovery_reports_missing_rebuild_layout(tmp_path):
    source = tmp_path / "protected.exe"
    source.write_bytes(_bootstrap_pe(32))
    destination = tmp_path / "unpack"
    messages = []
    result = EnigmaService().recover(
        source, output_directory=destination, progress=messages.append
    )
    assert result.executable is None and result.output_executable is None
    assert not (destination / source.name).exists()
    assert any("section recovery only" in message for message in messages)
    assert (destination / "sections" / "section-000-00001000.bin").exists()
    assert not list(tmp_path.glob(".unpack-*.tmp"))


def test_recovery_reads_the_input_once_for_all_static_steps(tmp_path, monkeypatch):
    source = tmp_path / "input.exe"
    source.write_bytes(_bootstrap_pe(32))
    read = Path.read_bytes
    calls = []

    def read_bytes(path):
        if path == source:
            calls.append(path)
        return read(path)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    result = EnigmaService().recover(source, metadata_rva=0x2040)
    assert len(result.recovered_sections) == 1
    assert calls == [source]


def test_cli_accepts_external_copies_layout_and_warns_about_unconfirmed_evb(
    tmp_path, capsys
):
    source = tmp_path / "protected.exe"
    source.write_bytes(_with_context(b"\0\0\0\0"))
    layout = tmp_path / "layout.json"
    layout.write_text(json.dumps({"copies": [[8, 4]]}), encoding="utf-8")
    destination = tmp_path / "output"
    assert (
        main(
            [
                str(source),
                "--enigma",
                "--enigma-metadata-rva",
                "0x2040",
                "--enigma-layout",
                str(layout),
                "-o",
                str(destination),
            ]
        )
        == 0
    )
    assert (
        destination / "sections" / "section-000-00001000.bin"
    ).read_bytes() == b"0123456789abcdef"
    assert "EVB status unconfirmed" in capsys.readouterr().err


def test_machine_bound_context_is_rejected_before_search_or_output(tmp_path):
    source = tmp_path / "protected.exe"
    source.write_bytes(_with_context(b"\0\1"))
    with pytest.raises(EnigmaFormatError, match="machine-dependent"):
        EnigmaService().recover(
            source,
            metadata_rva=0x2040,
            layout=EnigmaLayout(((0, 2),), machine_suffix=1),
            output_directory=tmp_path / "output",
        )
    assert not (tmp_path / "output").exists()


@pytest.mark.parametrize(
    "files",
    [
        [(Path("A.txt"), b"one"), (Path("a.TXT"), b"two")],
        [(Path("a"), b"one"), (Path("A/child"), b"two")],
        [(Path("A/child"), b"one"), (Path("a"), b"two")],
        [(Path("../outside"), b"one")],
    ],
)
def test_publication_rejects_collisions_and_cleans_staging(tmp_path, files):
    destination = tmp_path / "output"
    with pytest.raises(EnigmaFormatError):
        publish_files(destination, files)
    assert not destination.exists()
    assert not list(tmp_path.glob(".output-*.tmp"))


def test_publication_preserves_existing_output_and_cleans_write_failures(
    tmp_path, monkeypatch
):
    from exerepair.adapters import enigma_output

    destination = tmp_path / "output"
    destination.mkdir()
    sentinel = destination / "keep.txt"
    sentinel.write_bytes(b"keep")
    with pytest.raises(FileExistsError):
        publish_files(destination, [(Path("keep.txt"), b"replace")])
    assert sentinel.read_bytes() == b"keep"

    def failed_write(path, data):
        raise OSError("synthetic disk failure")

    monkeypatch.setattr(enigma_output, "write_new_file", failed_write)
    with pytest.raises(OSError, match="disk failure"):
        publish_files(tmp_path / "failed", [(Path("a"), b"one")])
    assert not (tmp_path / "failed").exists()
    assert not list(tmp_path.glob(".failed-*.tmp"))


@pytest.mark.parametrize(
    "arguments",
    [
        ["--mode", "devirt"],
        ["--mode", "scan", "123"],
        ["--mode", "runtime", "--mod", "cpu"],
        ["--mode", "scan", "--inspect"],
        ["--mode", "unpack", "--run"],
        ["--enigma", "--force"],
        ["--mode", "devirt", "100000000"],
    ],
)
def test_invalid_modes_are_rejected_before_opening_input(tmp_path, arguments, capsys):
    assert main([str(tmp_path / "missing.exe"), *arguments]) == 2
    assert "No such file" not in capsys.readouterr().err


def test_scan_devirt_and_runtime_cli_routes_with_exclusive_outputs(
    tmp_path, monkeypatch, capsys
):
    from exerepair import cli

    class Service:
        def scan(self, source):
            return (0x1200, 0x3400)

        def extract_runtime(self, source):
            return b"runtime"

        def devirtualize(self, source, rva, *, output=None):
            assert rva == 0x1200
            return EnigmaNativeCode("x64", rva, 0x140000000, 0x5000, b"\xc3", "ret\n")

    monkeypatch.setattr(cli, "EnigmaService", Service)
    source = tmp_path / "protected.exe"
    assert main([str(source), "--mode", "scan"]) == 0
    assert capsys.readouterr().out == "0x00001200\n0x00003400\n"
    assert main([str(source), "--mode", "devirt", "1200"]) == 0
    assert capsys.readouterr().out == "ret\n"
    assert main([str(source), "--mode", "runtime"]) == 0
    assert (tmp_path / "unpack" / "runtime.dll").read_bytes() == b"runtime"
    assert main([str(source), "--mode", "runtime"]) == 2
    assert (tmp_path / "unpack" / "runtime.dll").read_bytes() == b"runtime"


def test_service_rebuilds_verified_configuration_without_helper(tmp_path):
    context = bytearray(48)
    struct.pack_into("<I", context, 0, 0x2040)
    struct.pack_into("<I", context, 20, 0x1000)
    image = _with_context(context)
    source = tmp_path / "protected.exe"
    source.write_bytes(image)

    output = tmp_path / "output"
    layout = EnigmaLayout(
        ((0, 16), (16, 16), (32, 16)),
        data=0,
        relocations=4,
        entry=16,
        tls=32,
        machine_suffix=47,
        trampoline=0,
    )
    result = EnigmaService().recover(
        source, metadata_rva=0x2040, layout=layout, output_directory=output
    )
    rebuilt = PEImage.parse(result.executable)
    assert result.output_executable == output / source.name
    assert rebuilt.entry_rva == 0x1000
    assert result.recovered_sections[0].bytes == b"0123456789abcdef"
    assert result.executable == (output / source.name).read_bytes()
    assert source.read_bytes() == image


def test_layout_round_trip_and_format_bound_not_arbitrary_expansion_limit():
    layout = EnigmaLayout(
        ((0, 32),),
        data=0,
        relocations=4,
        entry=8,
        tls=12,
        machine_suffix=16,
        trampoline=0x1000,
    )
    assert EnigmaLayout.from_dict(json.loads(json.dumps(layout.to_dict()))) == layout
    assert layout.complete
    assert expanded_size(256 * 1024 * 1024 + 1) == 256 * 1024 * 1024 + 1


def test_python_pe_parser_rejects_nonempty_duplicate_rvas_and_invalid_alignment():
    image, _, _ = _configured_pe_fixture()
    mutable = bytearray(image)
    struct.pack_into("<I", mutable, 0x178 + 40 + 12, 0x1000)
    with pytest.raises(EnigmaFormatError, match="duplicate"):
        PEImage.parse(mutable)
    mutable = bytearray(image)
    struct.pack_into("<I", mutable, 0x98 + 36, 0x300)
    with pytest.raises(EnigmaFormatError, match="FileAlignment"):
        PEImage.parse(mutable)


def test_unavailable_codegen_does_not_create_an_output(tmp_path):
    output = tmp_path / "function.bin"
    with pytest.raises(EnigmaFormatError, match="not implemented"):
        EnigmaService().devirtualize(tmp_path / "input.exe", 0x1000, output=output)
    assert not output.exists()
