from __future__ import annotations

import struct

import pytest

from exerepair.application.enigma import EnigmaService
from exerepair.cli import main
from exerepair.formats.enigma import PEImage
from exerepair.formats.enigma_common import fix_branches
from exerepair.formats import evb
from exerepair.formats.pe_rebuild import rebuild_image
from tests.test_enigma_cpu import assemble
from tests.test_enigma_layout import configured_image, context_image, layout_runtime
from tests.test_enigma_recovery import literal_stream


def encoded_branches(data):
    encoded = bytearray(data)
    position = counter = 0
    while position + 6 < len(encoded):
        if encoded[position] in (0xE8, 0xE9):
            value = struct.unpack_from("<I", encoded, position + 1)[0]
            struct.pack_into(
                "<I", encoded, position + 1, (value + position) & 0xFFFFFFFF
            )
            position += 5
        elif encoded[position : position + 2] == b"\xff\x25":
            value = struct.unpack_from("<I", encoded, position + 2)[0]
            struct.pack_into(
                "<I", encoded, position + 2, (value + counter) & 0xFFFFFFFF
            )
            counter = (counter - 4) & 0xFFFFFFFF
            position += 6
        else:
            position += 1
    assert fix_branches(encoded) == data
    return bytes(encoded)


def embedded_image(loader, context=None, *, helper=False, buffers=()):
    pe = PEImage.parse(loader)
    context = context_image(loader) if context is None else context
    image = configured_image(
        context, loader, host_payload=b"\xc3" + bytes(15), buffers=buffers
    )
    host = PEImage.parse(image)
    engine = next(
        section.virtual_address
        for section in host.sections
        if section.name == ".runtime"
    )
    blob = engine + pe.size_of_image
    key = 0x5A3C1F97
    stream = literal_stream(encoded_branches(loader))
    count = len(stream) // 4
    ciphertext = bytes(
        value ^ (key >> ((index % 4) * 8) & 255) if index < count * 4 else value
        for index, value in enumerate(stream)
    )
    source = pe.image_base + blob + 0x100
    destination = pe.image_base + engine
    if pe.bitness == 32:
        setup = f"mov esi,{source}; mov ecx,{count}; mov edx,{key}; decode_words: xor dword ptr [esi],edx; add esi,4; dec ecx; jne decode_words; push {len(stream)}; push {source}; push {destination}; call {pe.image_base + blob + 0xE0}; push 0x2040; push 0; call {destination + pe.entry_rva}"
    else:
        setup = f"mov rsi,{source}; mov rcx,{count}; mov edx,{key}; decode_words: xor dword ptr [rsi],edx; add rsi,4; dec rcx; jne decode_words; mov rcx,{source}; mov rdx,{destination}; mov rax,{len(stream)}; call {pe.image_base + blob + 0xE0}; mov r8,0x2040; call {destination + pe.entry_rva}"
    if helper:
        setup = f"call {pe.image_base + blob + 0xC0}; " + setup
    code = assemble(setup, pe.bitness, pe.image_base + blob)
    assert len(code) < 0xE0
    data = bytearray(0x100)
    data[: len(code)] = code
    if helper:
        assert len(code) < 0xC0
        body = assemble(
            "mov eax,0x971F3C5A; bswap eax; xor edx,edx; mov ecx,1; mul ecx; div ecx; ret",
            pe.bitness,
            pe.image_base + blob + 0xC0,
        )
        assert len(body) < 0x20
        data[0xC0 : 0xC0 + len(body)] = body
    data[0xE0] = 0xC3
    data.extend(ciphertext)
    return rebuild_image(
        image,
        (),
        entry_rva=blob,
        new_sections=((".boot", blob, bytes(data), 0x60000020),),
    )


@pytest.mark.parametrize("bitness", [32, 64])
def test_embedded_loader_automatic_context_and_complete_recovery(
    tmp_path, bitness, monkeypatch
):
    import subprocess

    loader = layout_runtime(bitness)
    source = tmp_path / "protected.exe"
    source.write_bytes(embedded_image(loader))

    def unexpected_process(*args, **kwargs):
        pytest.fail("static recovery must not start an input or a helper process")

    monkeypatch.setattr(subprocess, "Popen", unexpected_process)
    service = EnigmaService()
    assert service.extract_runtime(source) == loader
    inspection = service.inspect(source)
    assert inspection.metadata_rva == 0x2040
    assert inspection.configuration.loader == loader
    assert inspection.configuration.layout.complete
    assert service.scan(source) == (0x80000,)
    result = service.recover(source, output_directory=tmp_path / "unpack")
    restored = PEImage.parse(result.executable)
    assert restored.bitness == bitness
    assert restored.entry_rva == 0x1000
    assert [section.name for section in restored.sections] == [".text", ".pack"]
    assert result.output_executable.read_bytes() == result.executable


@pytest.mark.parametrize("bitness", [32, 64])
def test_runtime_and_unpack_cli_use_the_embedded_loader(tmp_path, bitness, capsys):
    loader = layout_runtime(bitness)
    source = tmp_path / "protected.exe"
    source.write_bytes(embedded_image(loader))
    runtime = tmp_path / "runtime.dll"
    assert main([str(source), "--mode", "runtime", "-o", str(runtime)]) == 0
    assert runtime.read_bytes() == loader
    assert main([str(runtime), "--mode", "scan"]) == 0
    assert "0x00080000" in capsys.readouterr().out
    output = tmp_path / "unpack"
    assert main([str(source), "--mode", "unpack", "-o", str(output)]) == 0
    assert PEImage.parse((output / source.name).read_bytes()).entry_rva == 0x1000


@pytest.mark.parametrize("bitness", [32, 64])
def test_startup_helper_returns_before_the_decoder_without_becoming_metadata(
    tmp_path, bitness
):
    loader = layout_runtime(bitness)
    source = tmp_path / "protected.exe"
    source.write_bytes(embedded_image(loader, helper=True))
    inspection = EnigmaService().inspect(source)
    assert inspection.configuration.loader == loader
    assert inspection.metadata_rva == 0x2040


def evb_container(version, compressed, name="assets/readme.txt"):
    metadata, content = bytes(range(256)), bytes(reversed(range(256)))
    payload = b"ExeRepair virtual file validation\0"
    packed = literal_stream(payload)
    stored = (
        evb._decipher(struct.pack("<QI", 12, len(packed)), content)
        + evb._decipher(packed, content)
        if compressed
        else evb._decipher(payload, content)
    )
    directory = (
        struct.pack("<III", 0, 0, 1)
        + "%DEFAULT FOLDER%".encode("utf-16-le")
        + b"\0\0\x01"
    )
    file = (
        struct.pack("<III", 0, 0, 0)
        + name.encode("utf-16-le")
        + b"\0\0\x02\0\0"
        + struct.pack("<Q", len(payload))
        + bytes(29)
        + bytes(2)
    )
    if version == 1:
        file += struct.pack("<Q", len(stored))
        data = (
            evb._decipher(struct.pack("<I", len(directory)), metadata)
            + evb._decipher(directory, metadata)
            + evb._decipher(struct.pack("<I", len(file)), metadata)
            + evb._decipher(file, metadata)
            + stored
        )
        length = 120 + len(data)
    else:
        file += b"\0" + struct.pack("<QQ", 0, len(stored))
        tree = directory + file
        packed_tree = literal_stream(tree)
        data = (
            evb._decipher(struct.pack("<I", len(packed_tree)), metadata)
            + evb._decipher(struct.pack("<I", len(tree)), metadata)
            + evb._decipher(packed_tree, metadata)
            + stored
        )
        length = 120 + len(data)
    header = bytearray(64)
    struct.pack_into("<I", header, 4, 64)
    struct.pack_into("<I", header, 20, version)
    struct.pack_into("<QQ", header, 24, 120, length - 120)
    struct.pack_into("<Q", header, 48, length)
    return (
        bytes(56) + evb._decipher(header, metadata) + data,
        metadata + content,
        payload,
    )


@pytest.mark.parametrize("bitness", [32, 64])
@pytest.mark.parametrize("version", [1, 3])
@pytest.mark.parametrize("compressed", [False, True])
def test_automatic_loader_context_publishes_evb_with_the_rebuilt_executable(
    tmp_path, bitness, version, compressed
):
    loader = layout_runtime(bitness)
    context = context_image(loader)
    container, state, payload = evb_container(version, compressed)
    offset = 0x1A000 if bitness == 64 else 0x3000
    context[0x700:0x900] = state
    struct.pack_into("<II", context, 0xB00, len(container), offset)
    source = tmp_path / "protected.exe"
    source.write_bytes(embedded_image(loader, context, buffers=((offset, container),)))
    output = tmp_path / "unpack"
    messages = []
    result = EnigmaService().recover(
        source, output_directory=output, progress=messages.append
    )
    assert len(result.evb_files) == 1
    assert result.evb_files[0].path.as_posix() == "assets/readme.txt"
    assert result.evb_files[0].data == payload
    assert output.joinpath("assets", "readme.txt").read_bytes() == payload
    assert (output / source.name).read_bytes() == result.executable
    assert not any("status unconfirmed" in message for message in messages)


def test_invalid_evb_path_prevents_the_whole_output_publication(tmp_path):
    loader = layout_runtime()
    context = context_image(loader)
    container, state, _ = evb_container(3, True, "../escape.txt")
    context[0x700:0x900] = state
    struct.pack_into("<II", context, 0xB00, len(container), 0x3000)
    source = tmp_path / "protected.exe"
    source.write_bytes(embedded_image(loader, context, buffers=((0x3000, container),)))
    from exerepair.formats.enigma import EnigmaFormatError

    with pytest.raises(EnigmaFormatError, match="EVB path"):
        EnigmaService().recover(source, output_directory=tmp_path / "failed")
    assert not (tmp_path / "failed").exists()
    assert not (tmp_path / "escape.txt").exists()
