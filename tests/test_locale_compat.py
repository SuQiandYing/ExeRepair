import json
import struct
import xml.etree.ElementTree as ET

import pytest

from exerepair.api import build_code_page_compatibility
from exerepair.application.recovery import RepairService
from exerepair.cli import main
from exerepair.domain.recovery import RecoveryError
from exerepair.formats.enigma import PEImage
from exerepair.formats.pe_manifest import resource_directory_offset
from exerepair.workflows.repair import apply_binary_patch
from tests.test_pe_manifest import pe_resources, resource_image
from tests.helpers import make_pe


def ordinary_image(bitness):
    image = make_pe(bitness)
    optional = 0x98
    struct.pack_into("<I", image, optional + 0x10, 0x1000)
    struct.pack_into("<II", image, optional + 0x20, 0x1000, 0x200)
    struct.pack_into("<II", image, optional + 0x38, 0x2000, 0x200)
    struct.pack_into("<I", image, optional + (92 if bitness == 32 else 108), 16)
    return bytes(image)


def assert_manifest(image, locale):
    records = pe_resources(image)
    pe = PEImage.parse(image)
    manifests = [value for path, value in records.items() if path[:2] == (24, 1)]
    assert manifests
    for rva, size, code_page, _reserved in manifests:
        assert code_page == 65001
        manifest = ET.fromstring(image[pe.rva_to_offset(rva):pe.rva_to_offset(rva) + size])
        assert manifest.find(".//{http://schemas.microsoft.com/SMI/2019/WindowsSettings}activeCodePage").text == locale


@pytest.mark.parametrize("bitness", [32, 64])
@pytest.mark.parametrize("locale,minimum_os", [
    ("ja-JP", "Windows 11"), ("zh-CN", "Windows 11"),
    ("zh-TW", "Windows 11"), ("ko-KR", "Windows 11"),
    ("UTF-8", "Windows 10 1903"), ("Legacy", "Windows 11"),
])
def test_generic_compatibility_build_preserves_pe_and_replays(bitness, locale, minimum_os):
    original = resource_image(bitness)
    built = build_code_page_compatibility(original, locale)
    result = built.data
    old_pe, new_pe = PEImage.parse(original), PEImage.parse(result)
    assert new_pe.bitness == old_pe.bitness
    assert new_pe.entry_rva == old_pe.entry_rva
    assert new_pe.sections[:-1] == old_pe.sections
    assert result[old_pe.size_of_headers:len(original)] == original[old_pe.size_of_headers:]
    assert built.report["minimum_os"] == minimum_os
    assert built.report["host_registry_writes"] is False
    assert apply_binary_patch(original, built.patch) == result
    assert_manifest(result, locale)


@pytest.mark.parametrize("bitness", [32, 64])
@pytest.mark.parametrize("flags", [0x40000040, 0xC0000040])
def test_compatibility_extends_final_data_section_without_another_header(bitness, flags):
    original = bytearray(resource_image(bitness))
    table = 0x98 + (0xE0 if bitness == 32 else 0xF0)
    original[table:table + 8] = b".data\0\0\0"
    struct.pack_into("<I", original, table + 36, flags)
    # No new section-table slot is available, but appending to existing data
    # needs none. Nonzero header bytes must also remain intact.
    original[table + 40:table + 80] = b"X" * 40
    original = bytes(original)
    built = build_code_page_compatibility(original, "ja-JP")
    before, after = PEImage.parse(original), PEImage.parse(built.data)
    assert len(after.sections) == len(before.sections)
    assert after.entry_rva == before.entry_rva
    assert after.sections[-1].name == ".data"
    assert after.sections[-1].characteristics == flags
    assert after.sections[-1].raw_offset == before.sections[-1].raw_offset
    assert after.sections[-1].virtual_address == before.sections[-1].virtual_address
    assert after.sections[-1].raw_size > before.sections[-1].raw_size
    assert built.data[before.size_of_headers:len(original)] == original[before.size_of_headers:]
    assert built.data[table + 40:table + 80] == b"X" * 40
    assert pe_resources(built.data)[10, 1, 1033] == (0x1F00, 4, 0, 0)
    assert built.report["resource_layout"] == "extend-last-section"
    assert apply_binary_patch(original, built.patch) == built.data
    assert_manifest(built.data, "ja-JP")


@pytest.mark.parametrize("reason", ["overlay", "virtual_tail", "executable", "shared", "discardable"])
def test_compatibility_uses_separate_section_when_tail_cannot_be_extended(reason):
    original = bytearray(resource_image())
    struct.pack_into("<I", original, 0x178 + 36, 0xC0000040)
    if reason == "overlay":
        original += b"opaque overlay bytes"
    elif reason == "virtual_tail":
        struct.pack_into("<I", original, 0x178 + 8, 0x2000)
        struct.pack_into("<I", original, 0x98 + 56, 0x3000)
    else:
        extra = {"executable": 0x20000000, "shared": 0x10000000, "discardable": 0x02000000}[reason]
        struct.pack_into("<I", original, 0x178 + 36, 0xC0000040 | extra)
    original = bytes(original)
    built = build_code_page_compatibility(original, "ja-JP")
    before, after = PEImage.parse(original), PEImage.parse(built.data)
    assert after.sections[:-1] == before.sections
    assert after.sections[-1].name == ".compat"
    assert built.data[before.size_of_headers:len(original)] == original[before.size_of_headers:]
    assert built.report["resource_layout"] == "append-section"
    assert apply_binary_patch(original, built.patch) == built.data
    assert_manifest(built.data, "ja-JP")


@pytest.mark.parametrize("bitness", [32, 64])
@pytest.mark.parametrize("directory_count", [0, 2, 16])
def test_generic_compatibility_adds_resources_to_exe_without_them(bitness, directory_count):
    original = bytearray(ordinary_image(bitness))
    directory = 0x98 + (96 if bitness == 32 else 112)
    struct.pack_into("<I", original, directory - 4, directory_count)
    original[directory + directory_count * 8:directory + 16 * 8] = b"X" * ((16 - directory_count) * 8)
    original = bytes(original)
    result = build_code_page_compatibility(original, "ja-JP").data
    pe = PEImage.parse(result)
    rva, size = struct.unpack_from("<II", result, resource_directory_offset(result, pe))
    assert rva and size
    if directory_count == 0:
        assert result[directory:directory + 16] == bytes(16)
    assert_manifest(result, "ja-JP")


@pytest.mark.parametrize("bitness", [32, 64])
@pytest.mark.parametrize("empty", [False, True], ids=["virtual-payload", "empty-directory"])
def test_generic_compatibility_preserves_resources_in_virtual_section_tail(bitness, empty):
    original = bytearray(resource_image(bitness))
    pe = PEImage.parse(original)
    directory = resource_directory_offset(original, pe)
    section_table = 0x98 + (0xE0 if bitness == 32 else 0xF0)
    struct.pack_into("<I", original, section_table + 8, 0x3000)
    struct.pack_into("<I", original, 0x98 + 56, 0x4000)
    struct.pack_into("<I", original, directory + 4, 0x2800)
    struct.pack_into("<I", original, 0x2B0, 0x3000)
    if empty:
        struct.pack_into("<HH", original, 0x20C, 0, 0)
    original = bytes(original)

    built = build_code_page_compatibility(original, "ja-JP")
    if not empty:
        assert pe_resources(built.data)[10, 1, 1033] == (0x3000, 4, 0, 0)
    assert built.data[pe.size_of_headers:len(original)] == original[pe.size_of_headers:]
    assert apply_binary_patch(original, built.patch) == built.data
    assert_manifest(built.data, "ja-JP")


def test_generic_compatibility_service_publishes_a_verified_copy(tmp_path):
    source = tmp_path / "原版.exe"
    destination = tmp_path / "compat.exe"
    source.write_bytes(resource_image())
    result = RepairService().code_page_compatibility(source, destination, locale="ja-JP")
    assert source.read_bytes() == resource_image()
    assert result.output_path == destination
    assert_manifest(destination.read_bytes(), "ja-JP")
    patch = json.loads(result.diff_path.read_text(encoding="utf-8"))
    assert patch["modified_sha256"] == result.output_sha256
    assert apply_binary_patch(source.read_bytes(), patch) == destination.read_bytes()
    verification = json.loads(result.verification_path.read_text(encoding="utf-8"))
    assert verification["original_unchanged"] is True
    assert verification["runtime_launch_verified"] is False
    assert destination.with_name(destination.name + ".baseline.exe").read_bytes() == source.read_bytes()
    assert result.rollback_path.is_file()


def test_cli_creates_generic_copy_and_keeps_conflicting_user_output(tmp_path, capsys):
    source = tmp_path / "原版 含空格.exe"
    source.write_bytes(ordinary_image(64))
    arguments = [str(source), "--active-code-page", "ja-JP"]
    assert main(arguments) == 0
    output = source.with_name("原版 含空格_compatible.exe")
    first = output.read_bytes()
    assert_manifest(first, "ja-JP")
    assert main(arguments) == 0
    assert output.read_bytes() == first

    arguments[-1] = "zh-TW"
    assert main(arguments) == 2
    assert "--force" in capsys.readouterr().err
    assert output.read_bytes() == first
    assert main([*arguments, "--force"]) == 0
    assert_manifest(output.read_bytes(), "zh-TW")
    assert source.read_bytes() == ordinary_image(64)


def test_service_rejects_input_alias_even_when_force_is_requested(tmp_path):
    source = tmp_path / "original.exe"
    alias = tmp_path / "alias.exe"
    source.write_bytes(ordinary_image(32))
    alias.hardlink_to(source)
    with pytest.raises(RecoveryError, match="原始样本"):
        RepairService().code_page_compatibility(source, alias, locale="ja-JP", overwrite=True)
    assert source.read_bytes() == ordinary_image(32)


@pytest.mark.parametrize("option", ["--run", "--gui", "--inspect", "--enigma"])
def test_cli_rejects_mixed_execution_modes(option):
    with pytest.raises(SystemExit) as error:
        main(["target.exe", "--active-code-page", "ja-JP", option])
    assert error.value.code == 2


@pytest.mark.parametrize("locale", ["", "ja", "zh_CN", "UTF8", "012345"])
def test_generic_compatibility_rejects_invalid_locale(locale):
    with pytest.raises(RecoveryError):
        build_code_page_compatibility(ordinary_image(32), locale)


def test_generic_compatibility_rejects_pe_without_safe_header_slot():
    original = bytearray(ordinary_image(32))
    original[0x1A0:0x1A0 + 40] = b"X" * 40
    with pytest.raises(RecoveryError, match="空白 PE 节表槽"):
        build_code_page_compatibility(bytes(original), "ja-JP")


@pytest.mark.parametrize("invalid", ["signed", "dll", "truncated_directories"])
def test_generic_compatibility_rejects_unsupported_inputs(invalid):
    original = bytearray(ordinary_image(32))
    if invalid == "signed":
        struct.pack_into("<II", original, 0x98 + 96 + 32, len(original), 8)
        original += bytes(8)
    elif invalid == "dll":
        struct.pack_into("<H", original, 0x96, 0x2102)
    else:
        struct.pack_into("<I", original, 0x98 + 92, 17)
    with pytest.raises(RecoveryError):
        build_code_page_compatibility(bytes(original), "ja-JP")
