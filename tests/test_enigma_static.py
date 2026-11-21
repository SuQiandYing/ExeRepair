from __future__ import annotations

import ctypes
import os
import struct

import pytest

from exerepair.formats.enigma import EnigmaFormatError, PEImage
from exerepair.formats.enigma_loader import loader_layout, runtime_records, scan_entries
from exerepair.formats.enigma_static import StartupMachine
from exerepair.formats.enigma_unpack import ImportRecord, Recovered, _read_rva
from exerepair.formats.pe_rebuild import (
    checksum,
    directory,
    import_records,
    rebuild_image,
)
from tests.test_enigma_integration import _bootstrap_pe


def runtime_image(bitness: int) -> bytes:
    image = bytearray(0x6000)
    source = _bootstrap_pe(bitness)
    image[:0x400] = source[:0x400]
    struct.pack_into("<H", image, 0x96, 0x2102)
    struct.pack_into("<I", image, 0x98 + 16, 0x1000)
    struct.pack_into("<I", image, 0x98 + 56, len(image))
    header, table, record_at, block = 0x3800, 0x37B0, 0x2900, 0x4000
    if bitness == 32:
        image[0x1000:0x1006] = b"\x68" + struct.pack("<I", header) + b"\xc3"
        image[0x1A00:0x1A07] = bytes.fromhex("92e81a000000c3")
        image[0x1A20:0x1A25] = bytes.fromhex("f3a5f3a4c3")
    else:
        image[0x1000:0x100B] = b"\x49\xb8" + struct.pack("<Q", header) + b"\xc3"
        image[0x1A00:0x1A07] = bytes.fromhex("4889c84889d1c3")
    width = 88 if bitness == 64 else 72
    copies = ((0x100, 8), (0x120, 8), (0x140, 64))
    records = [bytearray(width) for _ in range(20)]
    for group, (destination, extent) in enumerate(copies):
        index = 5 + group * (8 if bitness == 64 else 7)
        if index >= len(records):
            records.extend(bytearray(width) for _ in range(index - len(records) + 1))
        size, dest, length, source_record, call = (
            records[index - n] for n in (5, 3, 2, 1, 0)
        )
        fields = (
            (
                (size, {0: 0x52, 16: 0x8D, 20: 0x3A, 40: 0x8F, 56: extent}),
                (
                    dest,
                    {0: 0x51, 16: 0x8C, 20: 0x36, 40: 0x8D, 44: 0x35, 56: destination},
                ),
                (length, {0: 0x52, 20: 0x2D, 40: 0x8D}),
                (source_record, {0: 0x52, 20: 0x37, 40: 0x8D, 44: 0x3A}),
                (call, {0: 0x60, 16: 0x90, 32: 0x1A00, 36: 1}),
            )
            if bitness == 64
            else (
                (size, {0: 0x52, 12: 0x8C, 16: 0x28, 32: 0x8F, 48: extent}),
                (dest, {0: 0x4D, 12: 0x8C, 16: 0x25, 32: 0x8F, 48: destination}),
                (length, {0: 0x52, 16: 0x26, 32: 0x8C, 36: 0x28}),
                (source_record, {0: 0x52, 16: 0x27, 32: 0x8C, 36: 0x2B}),
                (call, {0: 0x60, 12: 0x90, 28: 0x1A00}),
            )
        )
        for record, values in fields:
            for at, value in values.items():
                struct.pack_into("<I", record, at, value)
    table = header - 4 * len(records)
    for index, record in enumerate(records):
        at = record_at + index * width
        image[at : at + width] = record
        struct.pack_into("<I", image, table + index * 4, at)
    struct.pack_into("<III", image, header, 0, table, block)
    streams = b"".join(
        struct.pack("<II", root, len(data)) + data
        for root, data in ((0x1200, b"ab"), (0x1300, b"cd"))
    )
    dispatcher = (
        struct.pack("<Q", 0xC0DEC0DEC0DEC0DE) * 9 if bitness == 64 else bytes(72)
    )
    patches = tuple(index * 8 for index in range(9)) + (0, 0, len(dispatcher))
    payload = (
        struct.pack("<II", 2, len(streams))
        + streams
        + struct.pack("<I", 0)
        + struct.pack("<12I", *patches)
        + dispatcher
    )
    image[block : block + 4 + len(payload)] = struct.pack("<I", len(payload)) + payload
    return bytes(image)


@pytest.mark.parametrize("bitness", [32, 64])
def test_runtime_streams_and_configuration_projection(bitness):
    image = runtime_image(bitness)
    records = runtime_records(image)
    assert records.bitness == bitness
    assert records.streams == ((0x1200, b"ab"), (0x1300, b"cd"))
    assert scan_entries(image) == (0x1200, 0x1300)
    layout = loader_layout(image)
    assert layout.copies == ((0x100, 8), (0x120, 8), (0x140, 64))
    assert not layout.complete


@pytest.mark.parametrize(
    "field,value,message",
    [(0x4016, 0x1200, "Duplicate"), (0x4008, 0, "length"), (0x4000, 0xFFFF, "outside")],
)
def test_runtime_rejects_duplicate_truncated_and_mismatched_records(
    field, value, message
):
    image = bytearray(runtime_image(32))
    struct.pack_into("<I", image, field, value)
    with pytest.raises(EnigmaFormatError, match=message):
        runtime_records(image)


def test_runtime_checks_wide_dispatcher_patch_placeholders():
    image = bytearray(runtime_image(64))
    image[0x4054] ^= 1
    with pytest.raises(EnigmaFormatError, match="placeholder"):
        runtime_records(image)


def test_inspection_rejects_an_external_loader_with_a_different_architecture(tmp_path):
    from exerepair.application.enigma import EnigmaService
    from exerepair.formats.enigma_unpack import EnigmaLayout

    target = tmp_path / "input.exe"
    target.write_bytes(_bootstrap_pe(32))
    with pytest.raises(EnigmaFormatError, match="architecture"):
        EnigmaService().inspect(
            target,
            metadata_rva=0x2040,
            loader=runtime_image(64),
            layout=EnigmaLayout(((0, 4),)),
        )


@pytest.mark.parametrize("bitness", [32, 64])
def test_partial_register_writes_retain_only_proven_bits(bitness):
    image = _bootstrap_pe(bitness)
    machine = StartupMachine(image, PEImage.parse(image))
    machine.set_reg("dl", 0x42)
    assert machine.reg("dl") == 0x42
    assert machine.reg("edx") is None
    machine.set_reg("dh", 0x12)
    assert machine.reg("dx") == 0x1242
    machine.set_reg("edx", 0xFEDCBA98)
    machine.set_reg("dl", None)
    assert machine.reg("dh") == 0xBA
    assert machine.reg("edx") is None
    machine.set_reg("dl", 0x76)
    assert machine.reg("edx") == 0xFEDCBA76
    assert machine.reg("rdx") == 0xFEDCBA76


@pytest.mark.parametrize(
    "code,left,carry,result,overflow",
    [("14 00", 127, True, 128, True), ("1c 7f", 0, True, 128, False)],
)
def test_carry_arithmetic_preserves_signed_overflow_semantics(
    code, left, carry, result, overflow
):
    image = _bootstrap_pe(32)
    machine = StartupMachine(image, PEImage.parse(image))
    machine.set_reg("eax", left)
    machine.flags["c"] = carry
    instruction = next(machine.code.disasm(bytes.fromhex(code), machine.pc))
    machine.step(instruction)
    assert machine.reg("al") == result
    assert machine.flags["o"] == overflow


@pytest.mark.parametrize("bitness", [32, 64])
def test_import_rebuild_round_trip_keeps_names_ordinals_and_slots(bitness):
    image = _bootstrap_pe(bitness)
    width = bitness // 8
    records = (
        ImportRecord("kernel32.dll", "ExitProcess", None, 0x1100),
        ImportRecord("kernel32.dll", None, 37, 0x1100 + width),
        ImportRecord("user32.dll", "MessageBoxA", None, 0x1140),
    )
    output = rebuild_image(
        image, (Recovered(0x1000, bytes(0x800)),), entry_rva=0x1000, imports=records
    )
    pe = PEImage.parse(output)
    assert import_records(output, pe) == records
    assert len(pe.sections) == 3
    assert pe.sections[0].raw_size == 0x800
    assert _read_rva(output, pe, 0x1100 + 2 * width, width) == bytes(width)
    assert directory(output, pe, 4) == (0, 0)
    assert struct.unpack_from("<I", output, 0x98 + 64)[0] == checksum(output)
    assert PEImage.parse(image).sections[0].raw_size == 0x400


def test_rebuild_rejects_iat_collisions_and_expanded_section_overlap():
    image = _bootstrap_pe(32)
    records = (
        ImportRecord("one.dll", "a", None, 0x1100),
        ImportRecord("two.dll", "b", None, 0x1104),
    )
    with pytest.raises(EnigmaFormatError, match="null termination"):
        rebuild_image(image, (), entry_rva=0x1000, imports=records)
    with pytest.raises(EnigmaFormatError, match="overlap"):
        rebuild_image(image, (Recovered(0x1000, bytes(0x1001)),), entry_rva=0x1000)
    with pytest.raises(EnigmaFormatError, match="Duplicate"):
        rebuild_image(
            image, (Recovered(0x1000, b"a"), Recovered(0x1000, b"b")), entry_rva=0x1000
        )


def test_rebuild_grows_file_headers_without_changing_section_rvas():
    image = bytearray(_bootstrap_pe(32))
    struct.pack_into("<I", image, 0x98 + 60, 0x200)
    output = rebuild_image(
        bytes(image),
        (),
        entry_rva=0x1000,
        new_sections=(
            (".more", 0x3000, b"first", 0x40000040),
            (".last", 0x4000, b"second", 0x40000040),
        ),
    )
    pe = PEImage.parse(output)
    assert pe.size_of_headers == 0x400
    assert tuple(section.virtual_address for section in pe.sections) == (
        0x1000,
        0x2000,
        0x3000,
        0x4000,
    )
    assert _read_rva(output, pe, 0x1000, 16) == _read_rva(
        bytes(image), PEImage.parse(image), 0x1000, 16
    )
    assert _read_rva(output, pe, 0x4000, 6) == b"second"


@pytest.mark.skipif(os.name != "nt", reason="Windows image helper is unavailable")
@pytest.mark.parametrize("bitness", [32, 64])
def test_checksum_agrees_with_windows_image_helper(bitness):
    image = _bootstrap_pe(bitness) + b"odd"
    buffer = ctypes.create_string_buffer(image)
    stored, computed = ctypes.c_uint32(), ctypes.c_uint32()
    helper = ctypes.WinDLL("imagehlp").CheckSumMappedFile
    helper.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    helper.restype = ctypes.c_void_p
    assert helper(buffer, len(image), ctypes.byref(stored), ctypes.byref(computed))
    assert checksum(image) == computed.value


def test_import_parser_rejects_unterminated_descriptor_directory():
    image = bytearray(_bootstrap_pe(32))
    struct.pack_into("<I", image, 0x98 + 92, 16)
    struct.pack_into("<II", image, 0x98 + 96 + 8, 0x2100, 20)
    struct.pack_into("<IIIII", image, 0x900, 0x2140, 0, 0, 0x2150, 0x2160)
    image[0x940:0x944] = bytes(4)
    image[0x950:0x958] = b"one.dll\0"
    with pytest.raises(EnigmaFormatError, match="Unterminated.*descriptor"):
        import_records(bytes(image))
