from __future__ import annotations

from hashlib import md5
import struct

import pytest

from exerepair.application.enigma import EnigmaService
from exerepair.formats.enigma import EnigmaFormatError, PEImage
from exerepair.formats.enigma_common import Idea, crc32, decipher
from exerepair.formats.enigma_layout import Tokens, bootstrap
from exerepair.formats.enigma_loader import loader_layout, runtime_records
from exerepair.formats.enigma_unpack import Recovered
from exerepair.formats.pe_rebuild import import_records, rebuild_image
from tests.test_enigma_cpu import assemble
from tests.test_enigma_integration import _bootstrap_pe
from tests.test_enigma_recovery import _pe_fixture, literal_stream
from tests.test_enigma_vm import template_image


def put_record(records, index, fields):
    for offset, value in fields.items():
        struct.pack_into("<I", records[index], offset, value)


def idea_cipher(data, key):
    idea = key if isinstance(key, Idea) else Idea(key)
    feedback = idea.encrypt_block(bytes(8))
    result = bytearray()
    for at in range(0, len(data), 8):
        block = data[at : at + 8]
        if len(block) == 8:
            feedback = idea.encrypt_block(bytes(a ^ b for a, b in zip(block, feedback)))
            result.extend(feedback)
        else:
            result.extend(a ^ b for a, b in zip(block, idea.encrypt_block(feedback)))
    return bytes(result)


def layout_runtime(bitness=32, *, extensions=False, hooks=False):
    width = 88 if bitness == 64 else 72
    records = [bytearray(width) for _ in range(180)]
    copies = (
        ((0x100, 0xC4), (0x200, 0xA0), (0x400, 8), (0x500, 0xF4F8))
        if bitness == 64
        else ((0x100, 0x80), (0x200, 0x60), (0x300, 0x1000))
    )
    for group, (destination, extent) in enumerate(copies):
        call = 5 + group * (8 if bitness == 64 else 7)
        fields = (
            (
                (call - 5, {0: 0x52, 16: 0x8D, 20: 0x3A, 40: 0x8F, 56: extent}),
                (
                    call - 3,
                    {0: 0x51, 16: 0x8C, 20: 0x36, 40: 0x8D, 44: 0x35, 56: destination},
                ),
                (call - 2, {0: 0x52, 20: 0x2D, 40: 0x8D}),
                (call - 1, {0: 0x52, 20: 0x37, 40: 0x8D, 44: 0x3A}),
                (call, {0: 0x60, 16: 0x90, 32: 0x1A00, 36: 1}),
            )
            if bitness == 64
            else (
                (call - 5, {0: 0x52, 12: 0x8C, 16: 0x28, 32: 0x8F, 48: extent}),
                (call - 3, {0: 0x4D, 12: 0x8C, 16: 0x25, 32: 0x8F, 48: destination}),
                (call - 2, {0: 0x52, 12: 0x8C, 16: 0x26, 32: 0x8C, 36: 0x28}),
                (call - 1, {0: 0x52, 12: 0x8C, 16: 0x27, 32: 0x8C, 36: 0x2B}),
                (call, {0: 0x60, 12: 0x90, 28: 0x1A00}),
            )
        )
        for index, values in fields:
            put_record(records, index, values)
    source = _bootstrap_pe(bitness)
    image = bytearray(0x20000)
    image[:0x400] = source[:0x400]
    struct.pack_into("<H", image, 0x96, 0x2102)
    struct.pack_into("<II", image, 0x98 + 16, 0x1000, 0)
    struct.pack_into("<I", image, 0x98 + 56, len(image))
    table_at = 0x188 if bitness == 64 else 0x178
    struct.pack_into("<I", image, table_at + 8, 0x1000)
    struct.pack_into("<I", image, table_at + 40 + 8, 0x4000)
    base = PEImage.parse(image).image_base
    header, serialized, record_base = 0x6000, 0x7000, 0x8000

    def code(at, text):
        data = assemble(text, bitness, at)
        image[at : at + len(data)] = data

    if bitness == 64:
        code(0x1000, f"mov r8,{header}; ret")
        code(0x1A00, "mov rax,rcx; mov rcx,rdx; ret")
        values = {
            39: {0: 0x52, 20: 0x35, 40: 0x8D, 52: 1},
            40: {0: 0x50, 16: 0x8D, 20: 0x35, 28: 8 << 8, 32: 0x298, 40: 0x8F},
            41: {0: 0x2C, 16: 0x90, 32: 70},
            42: {0: 0x232},
            60: {0: 0x51, 20: 0x3D, 40: 0x8D, 44: 0x3A, 56: 0x70},
            65: {0: 0x51, 20: 0x37, 40: 0x8D, 44: 0x3A, 56: 0x70},
            66: {0: 0x52, 20: 0x2D, 40: 0x8F, 56: 16},
            67: {0: 0x60},
            68: {0: 0x4D, 16: 0x8D, 20: 0x3A, 40: 0x8F, 56: 16},
        }
    else:
        code(
            0x1000,
            f"push {header}; push dword ptr [{base + 0x5900}]; push dword ptr [{base + 0x5904}]; call 0x1500; call 0x1520; ret",
        )
        code(0x1500, "ret")
        code(0x1520, "jmp after; call 0x1500; call 0x1540; call 0x1550; after: ret")
        code(0x1540, "pushad; pushfd; ret")
        code(0x1550, f"jmp dword ptr [{base + 0x5910}]; ret")
        code(0x1A00, "xchg edx,eax; call 0x1A20; ret")
        code(
            0x1A20,
            "push esi; push edi; mov esi,eax; mov edi,edx; mov eax,ecx; shr ecx,2; rep movsd dword ptr es:[edi],dword ptr [esi]; mov ecx,eax; and ecx,3; rep movsb; pop edi; pop esi; ret",
        )
        code(0x1B00, "ret")
        code(0x1B10, "add eax,4; ret")
        code(0x1B20, "ret")
        code(
            0x1B40,
            "push ebx; xor ecx,ecx; next_word: mov ebx,[edx+ecx*4]; xor [eax+ecx*4+4],ebx; inc ecx; cmp ecx,4; jne next_word; pop ebx; ret",
        )
        code(
            0x2200,
            "push ebx; add esp,-8; mov ebx,eax; cmp dword ptr [ebx+0x228],0; je done; cmp dword ptr [ebx+0x22c],0; je done; call 0x2600; mov eax,[ebx+0x20]; mov edx,eax; add edx,[ebx+0x22c]; mov edx,[edx]; add eax,[ebx+0x228]; mov [eax],edx; call 0x2600; call 0x2600; call 0x2600; done: add esp,8; pop ebx; ret",
        )
        code(
            0x2400,
            f"push ebx; push esi; mov esi,[{base + 0x5900}]; mov eax,[esi]; cmp dword ptr [eax+0x144],0; je done; mov eax,[esi]; mov eax,[eax+0x148]; mov eax,[eax+0x140]; mov edx,[esi]; add eax,[edx+0x100]; mov edx,[esi]; add eax,[edx+0x20]; call 0x2700; done: pop esi; pop ebx; ret",
        )
        code(0x2600, f"jmp dword ptr [{base + 0x5220}]")
        code(
            0x2700,
            "mov bx,word ptr [edx+eax*2+8]; movzx esi,bx; and bx,0xfff; add esi,ecx; shr ebx,12; and ebx,15; sub ebx,3; jne done; mov ebx,edi; add [esi],ebx; done: ret",
        )
        struct.pack_into("<II", image, 0x98 + 104, 0x5000, 40)
        struct.pack_into("<IIIII", image, 0x5000, 0x5200, 0, 0, 0x5260, 0x5220)
        struct.pack_into("<I", image, 0x5200, 0x5240)
        image[0x5242:0x5251] = b"VirtualProtect\0"
        image[0x5260:0x526D] = b"kernel32.dll\0"

        def access(register, offset):
            return {
                0: 0x52,
                12: 0x8C,
                16: 0x25,
                32: 0x8D,
                36: 0x25 + register,
                44: 32 << 8,
                48: offset,
            }

        values = {
            29: access(0, 0),
            30: {0: 0x50, 12: 0x8D, 16: 0x25, 24: 8 << 8, 28: 0x240, 32: 0x8F},
            31: {0: 0x2C, 28: 60},
            32: {0: 0x232},
            42: {0: 0x51, 16: 0x26, 32: 0x8D, 36: 0x29, 48: 0x10},
            45: {0: 0x60, 12: 0x90, 28: 0x1B00},
            46: {0: 0x51, 16: 0x27, 32: 0x8D, 36: 0x29, 48: 0x10},
            48: {0: 0x4D, 12: 0x8C, 16: 0x25, 32: 0x8C, 36: 0x2B},
            49: {0: 0x52, 12: 0x8C, 16: 0x26, 32: 0x8F, 48: 16},
            50: {0: 0x60, 12: 0x90, 28: 0x1A00},
            51: {0: 0x4D, 12: 0x8C, 16: 0x2B, 32: 0x8F, 48: 16},
            80: {0: 0x60, 12: 0x90, 28: 0x1B10},
            81: {0: 0x5A, 12: 0x8C, 16: 0x25},
            84: access(0, 0x120),
            85: access(2, 0x100),
            86: access(2, 0x124),
            87: {0: 0x60, 12: 0x90, 28: 0x1B20},
            88: {0: 0x232, 28: 120},
            120: {0: 0x52, 12: 0x8D, 24: 8 << 8},
            121: {0: 2, 12: 0x8C, 16: 0x28},
            122: {0: 0x58, 12: 0x8D, 32: 0x8F, 48: 1},
            132: {0: 0x4D, 12: 0x8C, 16: 0x27, 32: 0x8F, 48: 0x380},
            140: {0: 0x60, 12: 0x90, 28: 0x1B20},
            141: {0: 0x61},
            165: {0: 0x52, 16: 0x25, 32: 0x8D, 48: 0x5900},
            166: access(0, 0),
            167: {0: 0x51, 12: 0x8C, 16: 0x27, 32: 0x8D, 36: 0x25, 48: 0x450},
            168: {0: 0x52, 16: 0x25, 32: 0x8D, 48: 0x5900},
            169: access(0, 0),
            170: {0: 0x60, 12: 0x90, 28: 0x1B40},
        }
        if extensions:
            for index, target, text in (
                (0, 0x2800, "mov dword ptr [ecx+12],0x80"),
                (2, 0x2830, "add dword ptr [ecx],0x100"),
                (3, 0x2860, "mov eax,[ecx+12]; mov [ecx+4],eax"),
                (4, 0x2890, "mov eax,[ecx+24]; mov [ecx+8],eax"),
            ):
                records[index] = bytearray(width)
                put_record(records, index, {0: 0x231, 4: target})
                code(target, text + "; mov eax,[esp+4]; inc eax; ret")
    if hooks:
        code(0x1D00, "jmp 0x1D20")
        code(0x1D40, "jmp 0x1D00")
        names, registry = 0x5B00, 0x5A00
        if bitness == 32:
            code(0x1D20, f"push {44 ^ 0x10203040}; jmp 0x1540")
            struct.pack_into("<II", image, 0x5940, base + registry, base + names)
            struct.pack_into("<II", image, names, base + 0x5C00, base + 0x5C20)
            struct.pack_into("<I", image, registry + 4, base + 0x1D00)
            values.update(
                {
                    99: {0: 0x52, 12: 0x8C, 16: 0x2B, 32: 0x8F, 48: 1},
                    100: {0: 0x52, 12: 0x8C, 16: 0x28, 32: 0x8D, 44: 1, 48: 0x5940},
                    101: {0: 0x52, 12: 0x8C, 16: 0x25, 32: 0x8D, 44: 1, 48: 0x5944},
                    108: {0: 0x4D, 12: 0x8D, 32: 0x8F, 48: 8},
                    109: {0: 0x4D, 12: 0x8C, 16: 0x28, 32: 0x8F, 48: 16},
                    110: {0: 1, 12: 0x8C, 16: 0x2B},
                    111: {0: 0x2D, 12: 0x90, 28: 103},
                }
            )
        else:
            code(0x1D20, "ret")
            struct.pack_into("<QQ", image, names, base + 0x5C00, base + 0x5C20)
            struct.pack_into("<Q", image, registry + 8, base + 0x1D00)
            values.update(
                {
                    99: {0: 0x28, 20: 0x35, 40: 0x8F, 56: 4},
                    100: {0: 0x51, 40: 0x8D, 52: 1, 56: names},
                    101: {0: 9, 20: 0x37, 44: 0x35, 64: 0x8F, 80: 16},
                    102: {0: 0x51, 40: 0x8D, 52: 1, 56: registry},
                    103: {0: 0x50, 16: 0x8D, 20: 0x3A, 40: 0x8F},
                }
            )
        image[0x5C00:0x5C0D] = b"kernel32.dll\0"
        image[0x5C20:0x5C2F] = b"GetProcAddress\0"
    for index, fields in values.items():
        put_record(records, index, fields)
    table = header - len(records) * 4
    for index, record in enumerate(records):
        at = record_base + index * width
        image[at : at + width] = record
        struct.pack_into("<I", image, table + index * 4, at)
    struct.pack_into("<III", image, header, 0x10203040, table, serialized)
    streams = struct.pack("<II", 0x80000, 1) + b"\0"
    dispatcher = (
        struct.pack("<Q", 0xC0DEC0DEC0DEC0DE) * 9 if bitness == 64 else bytes(40)
    )
    patches = tuple(index * (8 if bitness == 64 else 4) for index in range(9)) + (
        0,
        0,
        len(dispatcher),
    )
    block = (
        struct.pack("<II", 1, len(streams))
        + streams
        + struct.pack("<I", 0)
        + struct.pack("<12I", *patches)
        + dispatcher
    )
    image[serialized : serialized + 4 + len(block)] = (
        struct.pack("<I", len(block)) + block
    )
    return bytes(image)


@pytest.mark.parametrize("extensions", [False, True])
def test_automatic_x86_layout_proves_native_consumers_and_extensions(extensions):
    image = layout_runtime(extensions=extensions)
    layout = loader_layout(image)
    assert layout.complete
    assert layout.copies == ((0x100, 0x80), (0x200, 0x60), (0x300, 0x1000))
    assert (
        layout.data,
        layout.entry,
        layout.tls,
        layout.relocations,
        layout.machine_suffix,
        layout.trampoline,
    ) == (0x100, 0x200, 0x228, 0x140, 0x240, 0x1550)
    tokens = Tokens(image, runtime_records(image))
    fields = tokens.import_fields(layout.data, layout.entry, layout.context_size)
    assert (
        fields.descriptor,
        fields.name_key,
        fields.flag_size,
        fields.license_key,
    ) == (0x120, 0x381, 1, 0x450)
    assert bootstrap(image, runtime_records(image)) == (0x1540, 0x1550)


def test_automatic_wide_layout_has_its_own_field_widths():
    layout = loader_layout(layout_runtime(64))
    assert layout.complete
    assert (
        layout.data,
        layout.entry,
        layout.tls,
        layout.relocations,
        layout.machine_suffix,
    ) == (0x100, 0x200, 0x288, 0x158, 0x298)


def configured_image(
    context: bytes,
    loader: bytes,
    *,
    imports: bytes = b"",
    buffer_key=bytes(16),
    host_payload=None,
    host_extent=None,
    buffers=(),
    extra_sections=(),
    extra_descriptors=(),
    directories=None,
    runtime_rva=None,
):
    raw, _, _ = _pe_fixture()
    bitness = PEImage.parse(loader).bitness
    raw = bytearray(_bootstrap_pe(64) if bitness == 64 else raw)
    payload = bytes(16) if host_payload is None else host_payload
    raw[0x400 : 0x400 + len(payload)] = payload
    if host_extent is not None:
        struct.pack_into(
            "<I", raw, (0x188 if bitness == 64 else 0x178) + 8, host_extent
        )
    layout = loader_layout(loader)
    serialized = b"".join(context[at : at + size] for at, size in layout.copies)
    descriptor = bytearray(80)
    descriptor[0] = 1
    struct.pack_into("<III", descriptor, 8, len(payload), len(payload), 0x1000)
    struct.pack_into("<I", descriptor, 36, 0xE0000060)
    struct.pack_into("<I", descriptor, 60, crc32(payload))
    plain = bytearray(116 + len(extra_descriptors) * 80)
    struct.pack_into("<I", plain, 24, 1 + len(extra_descriptors))
    plain[28:108] = descriptor
    for index, extra in enumerate(extra_descriptors, 1):
        plain[28 + index * 80 : 108 + index * 80] = extra
    plain.extend(serialized)
    plain[:16] = md5(plain[16:]).digest()
    cipher = decipher(literal_stream(plain), md5(raw[0x400:0x800]).digest())
    pack = bytearray(0x22000 if bitness == 64 else 0x5000)
    entry_code = (
        b"\x68\x40\x20\x00\x00\xc3"
        if bitness == 32
        else assemble("mov r8,0x2040; ret", 64)
    )
    pack[: len(entry_code)] = entry_code
    struct.pack_into("<III", pack, 0x40, 1, len(cipher), len(plain))
    pack[0x4C:0x5C] = md5(cipher).digest()
    pack[0x5C : 0x5C + len(cipher)] = cipher
    if imports:
        packed = idea_cipher(literal_stream(imports), buffer_key)
        offset = 0x20000 if bitness == 64 else 0x2000
        pack[offset : offset + len(packed)] = packed
    for offset, data in buffers:
        assert 0 <= offset and offset + len(data) <= len(pack)
        pack[offset : offset + len(data)] = data
    engine = 0x2000 + len(pack) if runtime_rva is None else runtime_rva
    return rebuild_image(
        bytes(raw),
        (Recovered(0x2000, bytes(pack)),),
        entry_rva=0x2000,
        new_sections=(
            *extra_sections,
            (".runtime", engine, bytes(len(loader)), 0x60000020),
        ),
        directories=directories,
    )


def combined_runtime(bitness, **options):
    loader = bytearray(layout_runtime(bitness))
    vm = template_image(bitness, **options)
    source = runtime_records(vm)
    at = int.from_bytes(vm[source.header + 8 : source.header + 12], "little")
    extent = int.from_bytes(vm[at : at + 4], "little") + 4
    header = runtime_records(loader).header
    struct.pack_into("<I", loader, header + 8, 0x14000)
    loader[0x14000 : 0x14000 + extent] = vm[at : at + extent]
    return bytes(loader)


def context_image(loader):
    layout = loader_layout(loader)
    context = bytearray(layout.context_size)
    struct.pack_into("<I", context, layout.data, 0x2000)
    struct.pack_into("<I", context, layout.entry + 8, 0x1000)
    name_key = 0x581 if PEImage.parse(loader).bitness == 64 else 0x381
    context[name_key - 1] = 16
    context[name_key : name_key + 16] = bytes(range(16))
    return context


@pytest.mark.parametrize("key", [bytes(16), bytes(range(16, 32))])
def test_recovery_uses_the_complete_authorization_key_branch(tmp_path, key):
    loader = layout_runtime(extensions=True)
    context = context_image(loader)
    context[0x450:0x460] = key
    name_key = bytes(context[0x381:0x391])
    name_cipher = Idea(name_key)
    dll = b"kernel32.dll"
    api = b"ExitProcess"
    plain = b"\x01" + struct.pack("<H", len(dll)) + idea_cipher(dll, name_cipher)
    plain += (
        b"\x04"
        + struct.pack("<H", len(api))
        + idea_cipher(api, name_cipher)
        + struct.pack("<HII", 1, 0, 0x1000)
    )
    plain += (
        b"\x00"
        + struct.pack("<I", 0x80000011)
        + struct.pack("<HII", 1, 0, 0x1004)
        + b"\xff"
    )
    packed = idea_cipher(literal_stream(plain), key)
    struct.pack_into("<III", context, 0x120, 0x2000, len(packed), len(plain))
    source = tmp_path / "protected.exe"
    source.write_bytes(configured_image(context, loader, imports=plain, buffer_key=key))
    result = EnigmaService().recover(
        source, loader=loader, output_directory=tmp_path / "unpack"
    )
    symbols = import_records(result.executable)
    assert [(symbol.name, symbol.ordinal, symbol.iat_rva) for symbol in symbols] == [
        ("ExitProcess", None, 0x1000),
        (None, 17, 0x1004),
    ]
    assert ".runtime" not in [
        section.name for section in PEImage.parse(result.executable).sections
    ]


def test_machine_bound_suffix_is_rejected_after_verified_projection(tmp_path):
    loader = layout_runtime()
    context = context_image(loader)
    context[0x240] = 1
    source = tmp_path / "protected.exe"
    source.write_bytes(configured_image(context, loader))
    with pytest.raises(EnigmaFormatError, match="machine-dependent"):
        EnigmaService().inspect(source, loader=loader)


def test_plain_entry_and_empty_imports_rebuild_without_configuration_arguments(
    tmp_path,
):
    loader = layout_runtime()
    source = tmp_path / "protected.exe"
    source.write_bytes(configured_image(context_image(loader), loader))
    result = EnigmaService().recover(
        source, loader=loader, output_directory=tmp_path / "unpack"
    )
    assert PEImage.parse(result.executable).entry_rva == 0x1000
    assert (tmp_path / "unpack" / source.name).read_bytes() == result.executable


@pytest.mark.parametrize("bitness", [32, 64])
def test_api_forwarding_recovers_a_nonzero_iat_gap(tmp_path, bitness):
    loader = layout_runtime(bitness, hooks=True)
    context = context_image(loader)
    key_at = 0x581 if bitness == 64 else 0x381
    key = bytes(context[key_at : key_at + 16])
    dll, api = b"kernel32.dll", b"ExitProcess"
    plain = b"\x01" + struct.pack("<H", len(dll)) + idea_cipher(dll, key)
    plain += (
        b"\x04"
        + struct.pack("<H", len(api))
        + idea_cipher(api, key)
        + struct.pack("<HII", 1, 0, 0x1000)
    )
    width = bitness // 8
    plain += (
        b"\x00"
        + struct.pack("<Q" if bitness == 64 else "<I", (1 << (bitness - 1)) | 17)
        + struct.pack("<HII", 1, 0, 0x1000 + width * 2)
        + b"\xff"
    )
    packed = idea_cipher(literal_stream(plain), bytes(16))
    descriptor = 0x14C if bitness == 64 else 0x120
    struct.pack_into(
        "<III",
        context,
        descriptor,
        0x20000 if bitness == 64 else 0x2000,
        len(packed),
        len(plain),
    )
    base = PEImage.parse(loader).image_base
    engine = 0x24000 if bitness == 64 else 0x7000
    payload = (
        bytes(width)
        + (base + engine + 0x1D40).to_bytes(width, "little")
        + bytes(width * 2)
    )
    source = tmp_path / "protected.exe"
    source.write_bytes(
        configured_image(context, loader, imports=plain, host_payload=payload)
    )
    result = EnigmaService().recover(source, loader=loader)
    symbols = import_records(result.executable)
    assert [(symbol.name, symbol.ordinal, symbol.iat_rva) for symbol in symbols] == [
        ("ExitProcess", None, 0x1000),
        ("GetProcAddress", None, 0x1000 + width),
        (None, 17, 0x1000 + width * 2),
    ]
    assert PEImage.parse(result.executable).bitness == bitness
