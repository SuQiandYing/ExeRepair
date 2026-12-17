from __future__ import annotations

import struct

import pytest

from exerepair.application.recovery import RepairService
from exerepair.domain.recovery import RecoveryError
from exerepair.formats.enigma import PEImage, bcj_transform
from exerepair.formats.pe_rebuild import rebuild_image
from exerepair.workflows.payload_discovery import RC4_KSA, RC4_PRGA, discover_payload_static
from exerepair.workflows.profiles import identify_profile
from exerepair.workflows.repair import TRUE_RECORD, apply_binary_patch, predicate_record
from tests.test_enigma_bootstrap import _decoder
from tests.test_enigma_layout import configured_image, context_image, layout_runtime
from tests.test_enigma_recovery import literal_stream


def family_image(ksa=100, shift=0, *, damage=None):
    engine = bytearray(layout_runtime())
    header = struct.unpack_from("<I", engine, 0x1001)[0]
    table = struct.unpack_from("<I", engine, header + 4)[0]
    count = (header - table) // 4
    pointers = struct.unpack_from(f"<{count}I", engine, table)
    records = [bytearray(engine[p:p + 72]) for p in pointers]

    def record(index, values):
        records[index] = bytearray(72)
        for at, value in values.items():
            struct.pack_into("<I", records[index], at, value)

    for index, opcode, lt, left, rt, right, offset in (
        (ksa - 3, 0x52, 0x8C, 0x27, 0x8C, 0x2C, 0),
        (ksa - 2, 0x51, 0x8C, 0x26, 0x8D, 0x29, 0x108),
        (ksa - 1, 0x51, 0x8C, 0x25, 0x8D, 0x29, 8),
        (ksa + 4, 0x52, 0x8C, 0x25, 0x8C, 0x2B, 0),
        (ksa + 5, 0x52, 0x8C, 0x27, 0x8C, 0x25, 0),
        (ksa + 6, 0x52, 0x8C, 0x26, 0x8D, 0x28, 8),
    ):
        record(index, {0: opcode, 12: lt, 16: left, 32: rt, 36: right, 48: offset})
    for index, target in ((ksa, 0x2B00), (ksa + 7, 0x2C00)):
        record(index, {0: 0x60, 12: 0x90, 28: target})
    engine[0x2B00:0x2B00 + len(RC4_KSA)] = RC4_KSA
    engine[0x2C00:0x2C00 + len(RC4_PRGA)] = RC4_PRGA
    records[178] = TRUE_RECORD
    records[179] = predicate_record(0x1234)
    if damage == "abi":
        struct.pack_into("<I", records[ksa - 3], 36, 0x25)
    if damage == "routine":
        engine[0x2B00] ^= 1
    if damage == "predicate":
        records[177] = predicate_record(0x4321)
    if damage == "duplicate-rc4":
        records[175] = records[ksa]
        records[176] = records[ksa + 7]
        records[177] = TRUE_RECORD
    for index, value in enumerate(records):
        at = pointers[index] + shift
        engine[at:at + 72] = value
        struct.pack_into("<I", engine, table + shift + index * 4, at)
    struct.pack_into("<III", engine, header + shift, 0x10203040, table + shift, 0x7000)
    struct.pack_into("<I", engine, 0x1001, header + shift)
    engine = bytes(engine)
    host = configured_image(context_image(engine), engine, host_payload=b"portable payload")
    pe = PEImage.parse(host)
    entry = max(s.virtual_address + s.virtual_size for s in pe.sections)
    entry = (entry + 0xFFF) & ~0xFFF
    packed = literal_stream(bcj_transform(engine, encode=True))
    packed = packed.ljust((len(packed) + 3) // 4 * 4, b"\0")
    code = bytearray(0x1000 + len(packed))
    code[:38] = (b"\xeb\x08" + bytes(8) + b"\x60\xe8\0\0\0\0\x5d\x81\xed\x10\0\0\0\x81\xed"
                 + struct.pack("<I", entry) + b"\xe9\x04\0\0\0" + bytes(4))
    decoder = bytearray(_decoder(0x100, 0x100, 0x9B))
    struct.pack_into("<I", decoder, 1, entry)
    code[0x26:0x26 + len(decoder)] = decoder
    package = (b"The Enigma Protector version 1.31\0"
               + b"\x68" + struct.pack("<I", len(packed))
               + b"\x68" + struct.pack("<I", entry + 0x1000)
               + b"\x01\x2c\x24\x68" + struct.pack("<I", 0x76543210)
               + b"\xe8\0\0\0\0\x68\x40\x20\0\0")
    code[0x100:0x100 + len(package)] = package
    for index in range(0x100, 0x200):
        code[index] ^= 0x9B
    code[0x1000:] = b"".join(struct.pack("<I", word[0] ^ 0x76543210)
                              for word in struct.iter_unpack("<I", packed))
    return rebuild_image(host, (), entry_rva=entry,
                         new_sections=((".boot", entry, bytes(code), 0x60000020),))


@pytest.mark.parametrize("ksa,shift,damage", [(100, 0, None), (145, 0x200, "duplicate-rc4")])
def test_unknown_family_build_recovers_and_replays_without_a_process(tmp_path, monkeypatch, ksa, shift, damage):
    import json
    import subprocess

    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("target launched"))
    original = family_image(ksa, shift, damage=damage)
    source = tmp_path / "another-game.exe"
    source.write_bytes(original)
    profile = identify_profile(original)
    assert profile.ksa_index == ksa
    assert profile.prga_index == ksa + 7
    assert profile.vm_table_offset == 0x5D30 + shift
    assert profile.payloads == ()
    service = RepairService(compressor=literal_stream)
    first = service.repair(source, tmp_path / "first.exe", backend="cpu", search_count=1)
    second = service.repair(source, tmp_path / "second.exe", backend="cpu", search_count=1)
    assert first.output_path.read_bytes() == second.output_path.read_bytes()
    assert apply_binary_patch(original, json.loads(first.diff_path.read_text())) == first.output_path.read_bytes()
    assert source.read_bytes() == original
    assert first.recovered_payload_count == 1


@pytest.mark.parametrize("damage", ["abi", "routine", "predicate"])
def test_unknown_family_rejects_unsupported_or_ambiguous_records(damage):
    with pytest.raises(RecoveryError):
        discover_payload_static(family_image(damage=damage))
