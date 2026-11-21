from __future__ import annotations

from dataclasses import replace
from hashlib import md5
import struct

import pytest

from exerepair.application.enigma import EnigmaService
from exerepair.formats.enigma import EnigmaFormatError, PEImage
from exerepair.formats.enigma_loader import loader_layout
from exerepair.formats.enigma_loader import runtime_records
from exerepair.formats.enigma_unpack import _read_rva
from exerepair.formats.pe_rebuild import checksum, directory, import_records
from tests.pe_execution import execute
from tests.test_enigma_cpu import assemble
from tests.test_enigma_layout import (
    combined_runtime,
    configured_image,
    context_image,
    idea_cipher,
    layout_runtime,
)
from tests.test_enigma_recovery import literal_stream
from tests.test_enigma_vm import call_guest, restore_guest


def mapped_image(image):
    pe = PEImage.parse(image)
    mapped = bytearray(pe.size_of_image)
    mapped[: pe.size_of_headers] = image[: pe.size_of_headers]
    for section in pe.sections:
        mapped[section.virtual_address : section.virtual_address + section.raw_size] = (
            image[section.raw_offset : section.raw_offset + section.raw_size]
        )
    return bytes(mapped)


def import_stream(key, *, slot=0x1100):
    dll, api = b"kernel32.dll", b"ExitProcess"
    return (
        b"\x01"
        + struct.pack("<H", len(dll))
        + idea_cipher(dll, key)
        + b"\x04"
        + struct.pack("<H", len(api))
        + idea_cipher(api, key)
        + struct.pack("<HII", 1, 0, slot)
        + b"\xff"
    )


def zero_descriptor(rva, size, flags, *, enabled=True):
    descriptor = bytearray(80)
    descriptor[0] = int(enabled)
    struct.pack_into("<II", descriptor, 12, size, rva)
    struct.pack_into("<I", descriptor, 36, flags)
    return bytes(descriptor)


def test_vm_entry_rebuilds_multiple_roots_and_real_import_directory(tmp_path):
    loader = combined_runtime(
        32, extra_streams=((0x1240, struct.pack("<III", 1, 11, 255)),)
    )
    layout = loader_layout(loader)
    context = context_image(loader)
    struct.pack_into(
        "<III", context, layout.entry, 2, 0x1205, 0x7000 + layout.trampoline
    )
    imports = import_stream(bytes(context[0x381:0x391]))
    packed = idea_cipher(literal_stream(imports), bytes(16))
    struct.pack_into("<III", context, 0x120, 0x2000, len(packed), len(imports))
    host = bytearray(0x400)
    for root in (0x1200, 0x1240):
        host[root - 0x1000 : root - 0x1000 + 5] = b"\xe8" + struct.pack(
            "<I", 0x7000 + layout.trampoline - root - 5
        )
    source = tmp_path / "protected.exe"
    source.write_bytes(
        configured_image(context, loader, imports=imports, host_payload=host)
    )
    result = EnigmaService().recover(
        source, loader=loader, output_directory=tmp_path / "unpack"
    )
    image = result.executable
    pe = PEImage.parse(image)
    assert pe.entry_rva == 0x1200
    assert [section.name for section in pe.sections] == [".text", ".pack", ".repair"]
    assert import_records(image)[0].iat_rva == 0x1100
    assert struct.unpack_from("<I", image, 0x98 + 64)[0] == checksum(image)
    for root, expected in ((0x1200, 17), (0x1240, 21)):
        actual = execute(
            mapped_image(image),
            32,
            address=pe.image_base,
            entry=pe.image_base + root,
            registers={"0": 10},
            returns=True,
        )
        assert actual["pc"] == 0x30000000
        assert actual["registers"][0] == expected


def test_native_rebuild_preserves_escaped_data_after_removing_runtime(tmp_path):
    initial = combined_runtime(32, stream=struct.pack("<II", 1, 255))
    delta = runtime_records(initial).stream_offsets[0] + 4 - 0x1F000
    loader = bytearray(
        combined_runtime(
            32,
            handler=f"mov eax,[ebp+36]; sub eax,{delta}; mov [ebp],eax",
            stream=struct.pack("<II", 1, 255),
        )
    )
    loader[0x1F000:0x1F008] = b"VM-DATA!"
    loader = bytes(loader)
    layout = loader_layout(loader)
    context = context_image(loader)
    struct.pack_into(
        "<III", context, layout.entry, 2, 0x1205, 0x7000 + layout.trampoline
    )
    source = tmp_path / "protected.exe"
    source.write_bytes(configured_image(context, loader))
    result = EnigmaService().recover(source, loader=loader)
    image = result.executable
    pe = PEImage.parse(image)
    actual = execute(
        mapped_image(image),
        32,
        address=pe.image_base,
        entry=pe.image_base + pe.entry_rva,
        returns=True,
    )
    pointer = actual["registers"][0] - pe.image_base
    assert _read_rva(image, pe, pointer, 8) == b"VM-DATA!"
    assert pe.section_for_rva(pointer).name == ".repair"
    assert ".runtime" not in [section.name for section in pe.sections]


def test_encoded_entry_uses_verified_source_digest(tmp_path):
    loader = layout_runtime()
    layout = replace(
        loader_layout(loader),
        entry_cipher={"offset": 0x130, "bias": 7, "length": 0x134, "digest": 0x600},
    )
    context = context_image(loader)
    source_bytes = b"verified startup key source"
    key = md5(source_bytes).digest()
    context[layout.entry : layout.entry + 4] = idea_cipher(
        struct.pack("<I", 0x1000), key
    )
    context[0x600:0x610] = key
    struct.pack_into("<I", context, 0x130, 0x4800)
    struct.pack_into("<I", context, 0x134, len(source_bytes))
    source = tmp_path / "protected.exe"
    source.write_bytes(
        configured_image(context, loader, buffers=((0x4807, source_bytes),))
    )
    result = EnigmaService().recover(source, loader=loader, layout=layout)
    assert PEImage.parse(result.executable).entry_rva == 0x1000
    context[0x600] ^= 1
    source.write_bytes(
        configured_image(context, loader, buffers=((0x4807, source_bytes),))
    )
    with pytest.raises(EnigmaFormatError, match="digest"):
        EnigmaService().recover(
            source, loader=loader, layout=layout, output_directory=tmp_path / "failed"
        )
    assert not (tmp_path / "failed").exists()


@pytest.mark.parametrize("bitness", [32, 64])
def test_tls_template_can_end_in_bss_and_retains_callbacks_and_zero_fill(
    tmp_path, bitness
):
    loader = layout_runtime(bitness)
    layout = loader_layout(loader)
    context = context_image(loader)
    width = bitness // 8
    base = PEImage.parse(loader).image_base
    tls_offset = 0x1A000 if width == 8 else 0x4000
    struct.pack_into("<Q" if width == 8 else "<I", context, layout.tls, 0x1700)
    struct.pack_into("<Q" if width == 8 else "<I", context, layout.tls + width, 0x1100)
    host = bytearray(0x400)
    host[0x200] = 0xC3
    host[0x3F8:] = b"TLSBYTES"
    values = (
        base + 0x13F8,
        base + 0x1410,
        base + 0x1100,
        base + 0x2000 + tls_offset + 0x40,
    )
    tls = struct.pack("<4QII" if width == 8 else "<6I", *values, 12, 3 << 20)
    callbacks = (base + 0x1200).to_bytes(width, "little") + bytes(width)
    source = tmp_path / "protected.exe"
    source.write_bytes(
        configured_image(
            context,
            loader,
            host_payload=host,
            host_extent=0x1000,
            buffers=((tls_offset, tls), (tls_offset + 0x40, callbacks)),
            directories={9: (0x2000 + tls_offset, len(tls))},
        )
    )
    result = EnigmaService().recover(source, loader=loader)
    pe = PEImage.parse(result.executable)
    rva, size = directory(result.executable, pe, 9)
    raw = _read_rva(result.executable, pe, rva, size)
    restored = struct.unpack("<4QII" if width == 8 else "<6I", raw)
    start, end, index, callbacks = restored[:4]
    assert index == base + 0x1700
    assert restored[4:] == (12, 3 << 20)
    assert _read_rva(
        result.executable, pe, start - base, end - start
    ) == b"TLSBYTES" + bytes(16)
    assert (
        int.from_bytes(
            _read_rva(result.executable, pe, callbacks - base, width), "little"
        )
        == base + 0x1200
    )
    assert _read_rva(result.executable, pe, callbacks - base + width, width) == bytes(
        width
    )


@pytest.mark.parametrize("bitness", [32, 64])
def test_relocations_rebuild_native_and_tls_address_fixups(tmp_path, bitness):
    loader = (
        combined_runtime(
            32,
            handler="mov eax,[ebp+36]; mov [ebp],eax",
            stream=struct.pack("<II", 1, 255),
        )
        if bitness == 32
        else layout_runtime(64)
    )
    layout = loader_layout(loader)
    context = context_image(loader)
    width = bitness // 8
    base = PEImage.parse(loader).image_base
    tls_offset = 0x1A000 if width == 8 else 0x4000
    reloc_offset = 0x1B000 if width == 8 else 0x4400
    host = bytearray(0x400)
    host[0x200:0x205] = b"\xe8" + struct.pack("<I", 0x7000 + layout.trampoline - 0x1205)
    if bitness == 32:
        struct.pack_into(
            "<III", context, layout.entry, 2, 0x1205, 0x7000 + layout.trampoline
        )
    host[0x100 : 0x100 + width] = (base + 0x1200).to_bytes(width, "little")
    struct.pack_into("<Q" if width == 8 else "<I", context, layout.tls, 0x1180)
    struct.pack_into("<Q" if width == 8 else "<I", context, layout.tls + width, 0x1188)
    tls = struct.pack("<4QII" if width == 8 else "<6I", 0, 0, base + 0x1188, 0, 0, 0)
    relocs = struct.pack(
        "<IIHH", 0x1000, 12, (10 if width == 8 else 3) << 12 | 0x100, 0
    ) + (bytes(8) if width == 4 else b"")
    packed = literal_stream(relocs)
    struct.pack_into(
        "<III", context, layout.relocations, reloc_offset, len(packed), len(relocs)
    )
    source = tmp_path / "protected.exe"
    source.write_bytes(
        configured_image(
            context,
            loader,
            host_payload=host,
            buffers=((tls_offset, tls), (reloc_offset, packed)),
            directories={9: (0x2000 + tls_offset, len(tls))},
        )
    )
    image = EnigmaService().recover(source, loader=loader).executable
    pe = PEImage.parse(image)
    rva, size = directory(image, pe, 5)
    relocations = _read_rva(image, pe, rva, size)
    assert relocations[:12] == relocs[:12]
    entries = []
    at = 0
    while at < len(relocations):
        page, extent = struct.unpack_from("<II", relocations, at)
        entries.extend(
            page + (value & 0xFFF)
            for (value,) in struct.iter_unpack("<H", relocations[at + 8 : at + extent])
            if value >> 12
        )
        at += extent
    assert 0x1100 in entries and len(entries) >= 5
    assert all(pe.section_for_rva(fixup) for fixup in entries)
    assert struct.unpack_from("<H", image, 0x96)[0] & 1 == 0
    mapped = bytearray(mapped_image(image))
    for fixup in entries:
        value = int.from_bytes(mapped[fixup : fixup + width], "little") + 0x500000
        mapped[fixup : fixup + width] = value.to_bytes(width, "little")
    tls_rva, tls_size = directory(image, pe, 9)
    restored = struct.unpack(
        "<4QII" if width == 8 else "<6I", mapped[tls_rva : tls_rva + tls_size]
    )
    assert restored[2] == base + 0x500000 + 0x1180
    if width == 4:
        actual = execute(
            bytes(mapped),
            32,
            address=base + 0x500000,
            entry=base + 0x500000 + 0x1200,
            returns=True,
        )
        assert actual["pc"] == 0x30000000
        assert bytes(
            mapped[actual["registers"][0] - base - 0x500000 :][:4]
        ) == struct.pack("<I", 255)


def test_x64_startup_rebuild_restores_original_exception_section(tmp_path):
    base, engine, delta = 0x140000000, 0x25000, 0x28
    tail = (
        f"push qword ptr [rbp+128]; popfq; add qword ptr [rbp+32],{delta}; pushfq; pop qword ptr [rbp+128]; mov rcx,[rbp+32]; sub rcx,8; mov rdx,{base + 0x1240}; mov [rcx],rdx; mov [rbp+32],rcx; "
        + restore_guest(64)
    )
    loader = combined_runtime(
        64,
        handler=call_guest(64, base + 0x1220),
        stream=struct.pack("<II", 1, 9),
        extra_handlers=((9, tail),),
        continuation=True,
    )
    layout = loader_layout(loader)
    context = context_image(loader)
    struct.pack_into("<I", context, layout.entry + 8, 0x1200)
    host = bytearray(0x400)
    host[0x200:0x205] = b"\xe8" + struct.pack("<I", engine + layout.trampoline - 0x1205)
    callee = assemble("add rax,5; ret", 64, base + 0x1220)
    host[0x220 : 0x220 + len(callee)] = callee
    host[0x240] = 0xC3
    host[0x350:0x354] = b"\x01\x00\x00\x00"
    records = (
        (0x1200, 0x1210, 0x1350),
        (0x1220, 0x1230, 0x1350),
        (0x1240, 0x1250, 0x1350),
    )
    exceptions = b"".join(
        struct.pack("<III", *record)
        for record in (*records, (engine + 0x1000, engine + 0x1100, engine + 0x1300))
    )
    source = tmp_path / "protected.exe"
    source.write_bytes(
        configured_image(
            context,
            loader,
            host_payload=host,
            buffers=((0x1C000, exceptions),),
            extra_sections=((".pdata", 0x24000, bytes(0x200), 0x40000040),),
            extra_descriptors=(zero_descriptor(0x24000, 0x200, 0x40000040),),
            directories={3: (0x1E000, len(exceptions))},
            runtime_rva=engine,
        )
    )
    image = EnigmaService().recover(source, loader=loader).executable
    pe = PEImage.parse(image)
    assert directory(image, pe, 3) == (0x24000, 36)
    assert list(struct.iter_unpack("<III", _read_rva(image, pe, 0x24000, 36))) == list(
        records
    )
    assert ".runtime" not in [section.name for section in pe.sections]
    actual = execute(
        mapped_image(image),
        64,
        address=base,
        entry=base + 0x1200,
        registers={"0": 10},
        memory=[(0x20100000 + delta, (0x30000000).to_bytes(8, "little").hex())],
        returns=True,
    )
    assert actual["pc"] == 0x30000000
    assert actual["registers"][0] == 15


def test_iat_patch_extends_an_existing_recovered_section_without_duplicate_rva(
    tmp_path,
):
    loader = layout_runtime()
    context = context_image(loader)
    imports = import_stream(bytes(context[0x381:0x391]), slot=0x1700)
    packed = idea_cipher(literal_stream(imports), bytes(16))
    struct.pack_into("<III", context, 0x120, 0x2000, len(packed), len(imports))
    source = tmp_path / "protected.exe"
    source.write_bytes(
        configured_image(
            context,
            loader,
            imports=imports,
            host_payload=b"\xc3" + bytes(15),
            host_extent=0x1000,
        )
    )
    image = EnigmaService().recover(source, loader=loader).executable
    assert import_records(image)[0].iat_rva == 0x1700
    assert _read_rva(image, PEImage.parse(image), 0x1000, 16) == b"\xc3" + bytes(15)
