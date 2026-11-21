from __future__ import annotations

import struct
from dataclasses import replace

import pytest

from exerepair.application.enigma import EnigmaService
from exerepair.formats.enigma import EnigmaFormatError, PEImage
from exerepair.formats.enigma_codegen import generate
from exerepair.formats.enigma_cpu import Budget, REGISTERS
from exerepair.formats.enigma_loader import runtime_records
from exerepair.formats.enigma_vm import Profile, Session, compile_graphs, startup_bridge
from tests.pe_execution import execute
from tests.test_enigma_cpu import assemble
from tests.test_enigma_integration import _bootstrap_pe


def restore_guest(bitness):
    if bitness == 32:
        return (
            "push dword ptr [ebp+32]; popfd; "
            + "; ".join(
                f"mov {name},[ebp+{index * 4}]"
                for index, name in enumerate(
                    ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")
                )
                if index not in (4, 5)
            )
            + "; mov esp,[ebp+16]; mov ebp,[ebp+20]; ret"
        )
    return (
        "push qword ptr [rbp+128]; popfq; "
        + "; ".join(
            f"mov {name},[rbp+{index * 8}]"
            for index, name in enumerate(REGISTERS)
            if index not in (4, 5)
        )
        + "; mov rsp,[rbp+32]; mov rbp,[rbp+40]; ret"
    )


def call_guest(bitness, target):
    slots = 5
    if bitness == 64:
        body = f"sub rsp,0x30; mov rax,[rbp+136]; mov [rsp+0x20],rax; call qword ptr [rsi+{slots}]; add rsp,0x30; mov rcx,[rbp+32]; sub rcx,8; mov [rcx],rax; sub rcx,8; mov rdx,{target}; mov [rcx],rdx; mov [rbp+32],rcx"
    else:
        body = f"push dword ptr [ebp+36]; call dword ptr [esi+{slots}]; mov ecx,[ebp+16]; sub ecx,4; mov [ecx],eax; sub ecx,4; mov dword ptr [ecx],{target}; mov [ebp+16],ecx"
    return body + "; " + restore_guest(bitness)


def template_image(
    bitness: int,
    *,
    increment: int = 7,
    handler: str | None = None,
    stream: bytes | None = None,
    extra_handlers=(),
    extra_streams=(),
    continuation: bool = False,
) -> bytes:
    width = bitness // 8
    root = 0x1200
    source = _bootstrap_pe(bitness)
    slots = 5
    entry = slots + width * 9
    if bitness == 32:
        setup = f"pushad; pushfd; call anchor; anchor: pop esi; sub esi,{entry + 7}; mov ebp,esp; sub esp,0x100; xor edx,edx; jmp select_case; decoder: mov eax,[ebp+36]; mov edx,[eax]; add eax,4; mov [ebp+36],eax; select_case: push dword ptr [esi+{slots + 6 * width}]; push edx; call dword ptr [esi+{slots + 7 * width}]; jmp eax; tail: jmp decoder"
        initialize = (
            "lea edx,[ebp-128]; "
            + "; ".join(
                f"mov eax,[ebp+{offset}]; mov [edx+{index * 4}],eax"
                for index, offset in enumerate((32, 28, 24, 20, 16, 12, 8, 4, 0))
            )
            + f"; add dword ptr [edx+16],4; mov eax,[ebp+36]; sub eax,5; mov ebp,edx; push eax; call dword ptr [esi+{slots + 4 * width}]; mov [ebp+36],eax"
        )
        addition = "mov eax,[ebp+36]; mov ecx,[eax]; add eax,4; mov [ebp+36],eax; push dword ptr [ebp+32]; popfd; add dword ptr [ebp],ecx; pushfd; pop dword ptr [ebp+32]"
    else:
        saved = [index for index in range(16) if index != 4]
        pushes = "pushfq; " + "; ".join(f"push {REGISTERS[index]}" for index in saved)
        prefix_size = len(assemble(pushes, 64, entry))
        setup = (
            pushes
            + f"; lea rsi,[rip-{entry + prefix_size + 7}]; mov rbp,rsp; sub rsp,0x200; xor edx,edx; jmp select_case; decoder: mov rax,[rbp+136]; mov edx,[rax]; add rax,4; mov [rbp+136],rax; select_case: sub rsp,0x30; mov rax,[rsi+{slots + 6 * width}]; mov [rsp+0x28],rax; mov [rsp+0x20],rdx; call qword ptr [rsi+{slots + 7 * width}]; add rsp,0x30; jmp rax; tail: jmp decoder"
        )
        initialize = (
            "lea rdx,[rbp-256]; "
            + "; ".join(
                f"mov rax,[rbp+{(len(saved) - saved.index(index) - 1) * 8}]; mov [rdx+{index * 8}],rax"
                for index in saved
            )
            + f"; lea rax,[rbp+136]; mov [rdx+32],rax; mov rax,[rbp+120]; mov [rdx+128],rax; mov rax,[rbp+128]; sub rax,5; mov rbp,rdx; sub rsp,0x30; mov [rsp+0x20],rax; call qword ptr [rsi+{slots + 4 * width}]; add rsp,0x30; mov [rbp+136],rax"
        )
        addition = "mov rax,[rbp+136]; mov ecx,[rax]; add rax,4; mov [rbp+136],rax; push qword ptr [rbp+128]; popfq; add qword ptr [rbp],rcx; pushfq; pop qword ptr [rbp+128]"
    continuation_at = entry
    if continuation:
        setup = setup.rsplit("; tail:", 1)[0]
        continuation_at = entry + len(assemble(setup, bitness, entry))
        if bitness == 64:
            prefix_size = len(assemble(pushes, 64, continuation_at))
            setup += (
                "; continuation: "
                + pushes
                + f"; lea rsi,[rip-{continuation_at + prefix_size + 7}]; mov rbp,rsp; sub rsp,0x200; mov edx,2; jmp select_case"
            )
            initialize_continuation = (
                initialize.split("; lea rax,[rbp+136]")[0]
                + "; lea rax,[rbp+144]; mov [rdx+32],rax; mov rax,[rbp+120]; mov [rdx+128],rax; mov rax,[rbp+128]; mov rbp,rdx; mov [rbp+136],rax"
            )
        else:
            setup += f"; continuation: pushad; pushfd; call cont_anchor; cont_anchor: pop esi; sub esi,{continuation_at + 7}; mov ebp,esp; sub esp,0x100; mov edx,2; jmp select_case"
            initialize_continuation = (
                initialize.split("; add dword ptr [edx+16],4")[0]
                + "; add dword ptr [edx+16],8; mov eax,[ebp+36]; mov ebp,edx; mov [ebp+36],eax"
            )
        extra_handlers = ((2, initialize_continuation), *extra_handlers)
        setup += "; tail: jmp decoder"
    native = assemble(setup, bitness, entry)
    dispatcher = (
        b"\xe9"
        + struct.pack("<I", entry - 5)
        + (struct.pack("<Q", 0xC0DEC0DEC0DEC0DE) * 9 if bitness == 64 else bytes(36))
        + native
    )
    decoded = list(
        __import__("exerepair.formats.enigma_static", fromlist=["decoder"])
        .decoder(bitness)
        .disasm(native, entry)
    )
    tail = decoded[-1].address
    patches = tuple(slots + index * width for index in range(9)) + (
        continuation_at,
        tail,
        len(dispatcher),
    )
    stream = struct.pack("<III", 1, increment, 255) if stream is None else stream
    streams = b"".join(
        struct.pack("<II", at, len(data)) + data
        for at, data in ((root, stream), *extra_streams)
    )
    handlers = [
        (0, assemble(initialize, bitness)),
        (1, assemble(addition if handler is None else handler, bitness)),
        (255, assemble(restore_guest(bitness), bitness)),
    ]
    handlers.extend(
        (identifier, assemble(text, bitness)) for identifier, text in extra_handlers
    )
    payload = (
        struct.pack("<II", 1 + len(extra_streams), len(streams))
        + streams
        + struct.pack("<I", len(handlers))
    )
    payload += b"".join(
        struct.pack("<II", identifier, len(data)) + data
        for identifier, data in handlers
    )
    payload += struct.pack("<12I", *patches) + dispatcher
    image = bytearray(0xA000)
    image[:0x400] = source[:0x400]
    struct.pack_into("<H", image, 0x96, 0x2102)
    struct.pack_into("<I", image, 0x98 + 16, 0x1000)
    struct.pack_into("<I", image, 0x98 + 56, len(image))
    header, table, block = 0x4800, 0x47FC, 0x5000
    struct.pack_into("<I", image, table, 0x3000)
    struct.pack_into("<III", image, header, 0x10203040, table, block)
    image[0x1000 : 0x1006 if bitness == 32 else 0x100B] = (
        b"\x68" + struct.pack("<I", header) + b"\xc3"
        if bitness == 32
        else b"\x49\xb8" + struct.pack("<Q", header) + b"\xc3"
    )
    image[block : block + 4 + len(payload)] = struct.pack("<I", len(payload)) + payload
    return bytes(image)


@pytest.mark.parametrize("bitness", [32, 64])
def test_vm_dispatcher_handlers_generate_equivalent_native_code(bitness):
    image = template_image(bitness)
    profile = Profile.parse(image)
    graphs = compile_graphs(profile, (0x1200,), seconds=20)
    program = generate(graphs, profile.base, 0xB000)
    actual = execute(
        program.code,
        bitness,
        address=profile.base + program.rva,
        registers={"0": 0x7FFFFFFC},
    )
    assert actual["pc"] == 0x30000000
    assert actual["registers"][0] == 0x80000003
    assert actual["registers"][4] == 0x20100000 + bitness // 8
    for index, value in enumerate(actual["registers"]):
        if index not in (0, 4):
            assert value == 0x123400 + index * 0x103
    reference = execute(
        assemble("add eax,7" if bitness == 32 else "add rax,7", bitness),
        bitness,
        registers={"0": 0x7FFFFFFC},
    )
    assert (actual["flags"] ^ reference["flags"]) & 0x8D5 == 0
    assert program.blocks >= 3
    assert "vm_00001200:" in program.assembly


@pytest.mark.parametrize("bitness", [32, 64])
def test_devirtualize_api_and_file_modes(tmp_path, bitness):
    source = tmp_path / "runtime.dll"
    source.write_bytes(template_image(bitness))
    binary = tmp_path / "function.bin"
    result = EnigmaService().devirtualize(source, 0x1200, output=binary)
    assert binary.read_bytes() == result.code
    assembly = tmp_path / "function.asm"
    EnigmaService().devirtualize(source, 0x1200, output=assembly)
    assert assembly.read_text(encoding="utf-8") == result.assembly
    with pytest.raises(FileExistsError):
        EnigmaService().devirtualize(source, 0x1200, output=binary)
    missing = tmp_path / "unsupported.bin"
    with pytest.raises(EnigmaFormatError, match="registered"):
        EnigmaService().devirtualize(source, 0x1210, output=missing)
    assert not missing.exists()


def test_vm_metadata_decoder_is_derived_from_its_continuation():
    image = template_image(32)
    runtime = runtime_records(image)
    assert runtime.handlers
    assert runtime.stream_offsets[0] > 0x5000
    assert runtime.patches[10] < len(runtime.dispatcher)


@pytest.mark.parametrize("bitness", [32, 64])
@pytest.mark.parametrize("initial", [0, 1, 6, 7, 0x80000000])
def test_guest_diamond_preserves_both_branch_effects(bitness, initial):
    a, bp = ("rax", "rbp") if bitness == 64 else ("eax", "ebp")
    size, flag_offset, pop, push = (
        ("qword", 128, "popfq", "pushfq")
        if bitness == 64
        else ("dword", 32, "popfd", "pushfd")
    )
    body = f"mov {a},[{bp}]; test {a},1; jz even; add {a},3; jmp finish; even: sub {a},2; finish: mov [{bp}],{a}; {push}; pop {size} ptr [{bp}+{flag_offset}]"
    profile = Profile.parse(
        template_image(bitness, handler=body, stream=struct.pack("<II", 1, 255))
    )
    graphs = compile_graphs(profile, (0x1200,), seconds=20)
    assert any(block.end.kind == "branch" for block in graphs[0].blocks)
    program = generate(graphs, profile.base, 0xB000)
    actual = execute(
        program.code,
        bitness,
        address=profile.base + program.rva,
        registers={"0": initial},
    )
    reference = execute(
        assemble(
            f"test {a},1; jz even; add {a},3; jmp finish; even: sub {a},2; finish: ret",
            bitness,
        ),
        bitness,
        registers={"0": initial},
    )
    assert actual["pc"] == 0x30000000
    assert actual["registers"] == reference["registers"]
    assert (actual["flags"] ^ reference["flags"]) & 0x8D5 == 0


@pytest.mark.parametrize("bitness", [32, 64])
def test_guest_loop_converges_without_unrolling_input_values(bitness):
    a, c, bp = ("rax", "rcx", "rbp") if bitness == 64 else ("eax", "ecx", "ebp")
    size, flag_offset, push = (
        ("qword", 128, "pushfq") if bitness == 64 else ("dword", 32, "pushfd")
    )
    calculate = f"and {a},7; xor {c},{c}; again: test {a},{a}; jz finished; add {c},{a}; dec {a}; jmp again; finished: mov {a},{c}"
    body = f"mov {a},[{bp}]; {calculate}; mov [{bp}],{a}; {push}; pop {size} ptr [{bp}+{flag_offset}]"
    profile = Profile.parse(
        template_image(bitness, handler=body, stream=struct.pack("<II", 1, 255))
    )
    graphs = compile_graphs(profile, (0x1200,), seconds=20)
    assert len(graphs[0].blocks) < 20
    program = generate(graphs, profile.base, 0xB000)
    for initial in (0, 1, 7, 0xFFFFFFFF):
        actual = execute(
            program.code,
            bitness,
            address=profile.base + program.rva,
            registers={"0": initial},
        )
        expected = (initial & 7) * ((initial & 7) + 1) // 2
        assert actual["pc"] == 0x30000000
        assert actual["registers"][0] == expected
        assert actual["registers"][1] == 0x123503


@pytest.mark.parametrize("bitness", [32, 64])
@pytest.mark.parametrize("aliased", [False, True])
def test_host_reads_writes_and_alias_invalidation(bitness, aliased):
    a, c, d, b, bp = (
        ("rax", "rcx", "rdx", "rbx", "rbp")
        if bitness == 64
        else ("eax", "ecx", "edx", "ebx", "ebp")
    )
    width = bitness // 8
    body = f"mov {a},[{bp}]; mov {d},[{a}]; mov [{bp}+{2 * width}],{d}; mov {c},[{bp}+{width}]; mov {b},[{bp}+{3 * width}]; mov [{c}],{b}; mov {d},[{a}]; mov [{bp}+{3 * width}],{d}"
    profile = Profile.parse(
        template_image(bitness, handler=body, stream=struct.pack("<II", 1, 255))
    )
    program = generate(
        compile_graphs(profile, (0x1200,), seconds=20), profile.base, 0xB000
    )
    source, destination = 0x21000000, 0x21000000 if aliased else 0x21001000
    before, written = 0x76543210, 0xAABBCCDD
    memory = [(source, before.to_bytes(width, "little").hex())]
    if not aliased:
        memory.append((destination, bytes(width).hex()))
    actual = execute(
        program.code,
        bitness,
        address=profile.base + program.rva,
        registers={"0": source, "1": destination, "3": written},
        memory=memory,
    )
    assert actual["pc"] == 0x30000000
    assert actual["registers"][2] == before
    assert actual["registers"][3] == (written if aliased else before)
    assert bytes.fromhex(dict(actual["memory"])[destination]) == written.to_bytes(
        width, "little"
    )


@pytest.mark.parametrize("bitness", [32, 64])
def test_forward_copy_callback_keeps_overlap_order(bitness):
    if bitness == 64:
        body = "sub rsp,0x40; mov rax,[rbp]; mov [rsp+0x20],rax; inc rax; mov [rsp+0x28],rax; mov qword ptr [rsp+0x30],5; call qword ptr [rsi+69]; add rsp,0x40"
    else:
        body = "mov eax,[ebp]; lea edx,[eax+1]; push 5; push edx; push eax; call dword ptr [esi+37]"
    profile = Profile.parse(
        template_image(bitness, handler=body, stream=struct.pack("<II", 1, 255))
    )
    program = generate(
        compile_graphs(profile, (0x1200,), seconds=20), profile.base, 0xB000
    )
    actual = execute(
        program.code,
        bitness,
        address=profile.base + program.rva,
        registers={"0": 0x21000000},
        memory=[(0x21000000, b"abcdef".hex())],
    )
    assert actual["pc"] == 0x30000000
    assert bytes.fromhex(actual["memory"][0][1]) == b"aaaaaa"


@pytest.mark.parametrize("bitness", [32, 64])
def test_internal_call_and_continuation_are_generated_together(bitness):
    base = PEImage.parse(_bootstrap_pe(bitness)).image_base
    profile = Profile.parse(
        template_image(
            bitness,
            handler=call_guest(bitness, base + 0x1400),
            stream=struct.pack("<II", 1, 255),
            extra_handlers=(
                (
                    3,
                    "add dword ptr [ebp],9"
                    if bitness == 32
                    else "add qword ptr [rbp],9",
                ),
            ),
            extra_streams=((0x1400, struct.pack("<II", 3, 255)),),
            continuation=True,
        )
    )
    graphs = compile_graphs(profile, (0x1200,), seconds=20)
    program = generate(graphs, profile.base, 0xB000)
    assert {start[0] for start in program.entries} == {"function", "continuation"}
    assert ("function", 0x1400) in program.entries
    actual = execute(
        program.code, bitness, address=profile.base + program.rva, registers={"0": 10}
    )
    assert actual["pc"] == 0x30000000
    assert actual["registers"][0] == 19
    assert actual["registers"][4] == 0x20100000 + bitness // 8
    for index, value in enumerate(actual["registers"]):
        if index not in (0, 4):
            assert value == 0x123400 + index * 0x103


@pytest.mark.parametrize("bitness", [32, 64])
def test_bytecode_data_addresses_and_relocations(bitness):
    body = (
        "mov eax,[ebp+36]; mov [ebp],eax"
        if bitness == 32
        else "mov rax,[rbp+136]; mov [rbp],rax"
    )
    profile = Profile.parse(
        template_image(bitness, handler=body, stream=struct.pack("<II", 1, 255))
    )
    program = generate(
        compile_graphs(profile, (0x1200,), seconds=20), profile.base, 0xB000
    )
    assert program.relocations
    for displacement in (0, 0x500000):
        code = bytearray(program.code)
        width = bitness // 8
        for relocation in program.relocations:
            at = relocation - program.rva
            value = int.from_bytes(code[at : at + width], "little") + displacement
            code[at : at + width] = value.to_bytes(width, "little")
        actual = execute(
            bytes(code), bitness, address=profile.base + program.rva + displacement
        )
        at = actual["registers"][0] - profile.base - program.rva - displacement
        assert bytes(code[at : at + 4]) == struct.pack("<I", 255)
        assert actual["pc"] == 0x30000000


@pytest.mark.parametrize("bitness", [32, 64])
def test_multiple_bytecode_pointers_share_storage_and_relative_offsets(bitness):
    a, bp, cursor, width = (
        ("rax", "rbp", 136, 8) if bitness == 64 else ("eax", "ebp", 36, 4)
    )
    body = f"mov {a},[{bp}+{cursor}]; mov [{bp}],{a}; add {a},4; mov [{bp}+{width * 2}],{a}"
    profile = Profile.parse(
        template_image(
            bitness, handler=body, stream=struct.pack("<III", 1, 255, 0xC0FFEE)
        )
    )
    program = generate(
        compile_graphs(profile, (0x1200,), seconds=20), profile.base, 0xB000
    )
    actual = execute(program.code, bitness, address=profile.base + program.rva)
    left, right = actual["registers"][0], actual["registers"][2]
    assert right - left == 4
    offset = left - profile.base - program.rva
    assert program.code[offset : offset + 8] == struct.pack("<II", 255, 0xC0FFEE)


@pytest.mark.parametrize("bitness", [32, 64])
def test_escaped_runtime_data_is_linked_and_rebased_with_native_output(bitness):
    initial = Profile.parse(template_image(bitness, stream=struct.pack("<II", 1, 255)))
    offset = initial.runtime.stream_offsets[0] + 4 - 0x3100
    a, bp, cursor = ("rax", "rbp", 136) if bitness == 64 else ("eax", "ebp", 36)
    body = f"mov {a},[{bp}+{cursor}]; sub {a},{offset}; mov [{bp}],{a}"
    image = bytearray(
        template_image(bitness, handler=body, stream=struct.pack("<II", 1, 255))
    )
    image[0x3100:0x3108] = b"VM-DATA!"
    profile = Profile.parse(image)
    program = generate(
        compile_graphs(profile, (0x1200,), seconds=20), profile.base, 0xB000
    )
    for displacement in (0, 0x500000):
        code = bytearray(program.code)
        width = bitness // 8
        for relocation in program.relocations:
            at = relocation - program.rva
            value = int.from_bytes(code[at : at + width], "little") + displacement
            code[at : at + width] = value.to_bytes(width, "little")
        actual = execute(
            bytes(code), bitness, address=profile.base + program.rva + displacement
        )
        at = actual["registers"][0] - profile.base - program.rva - displacement
        assert bytes(code[at : at + 8]) == b"VM-DATA!"
        assert actual["pc"] == 0x30000000


@pytest.mark.parametrize("bitness", [32, 64])
def test_runtime_data_with_guest_offset_keeps_the_mapped_extent(bitness):
    a, bp, cursor = ("rax", "rbp", 136) if bitness == 64 else ("eax", "ebp", 36)
    body = f"mov {a},[{bp}+{cursor}]; add {a},[{bp}]; mov [{bp}],{a}"
    image = bytearray(
        template_image(bitness, handler=body, stream=struct.pack("<II", 1, 255))
    )
    offset = runtime_records(image).stream_offsets[0] + 4 + 0x500
    image[offset : offset + 8] = b"VM-DATA!"
    profile = Profile.parse(image)
    program = generate(
        compile_graphs(profile, (0x1200,), seconds=20), profile.base, 0xB000
    )
    actual = execute(
        program.code,
        bitness,
        address=profile.base + program.rva,
        registers={"0": 0x500},
    )
    at = actual["registers"][0] - profile.base - program.rva
    assert program.code[at : at + 8] == b"VM-DATA!"


@pytest.mark.parametrize("bitness", [32, 64])
def test_host_header_specialization_preserves_fields_changed_by_rebuilding(bitness):
    image = template_image(bitness)
    header = bytearray(_bootstrap_pe(bitness)[:0x400])
    directory = 0x98 + (112 if bitness == 64 else 96)
    struct.pack_into("<I", header, directory - 4, 16)
    profile = replace(Profile.parse(image), header=bytes(header))
    session = Session(profile, ("function", 0x1200), 0x1200, Budget(20))
    state = session.initial
    base = session.expressions.intern("imagebase", bitness)
    from exerepair.formats.enigma_expr import Facts, Value

    address = Value(base, Facts.const(profile.base, bitness))

    def read(offset, size):
        pointer = session.cpu.operation(
            "add", address, session.cpu.constant(offset), bitness
        )
        return session.cpu.read(state, pointer, size)

    for offset, size in ((0, 2), (0x3C, 4), (0x80, 4), (0x84, 2), (0x98, 2)):
        value = read(offset, size)
        assert value.get(session.expressions) == int.from_bytes(
            header[offset : offset + size], "little"
        )
    assert read(directory - 4, 4).get(session.expressions) == 16
    assert read(directory + 14 * 8, 8).get(session.expressions) == 0
    for offset, size in ((0x86, 2), (0xA8, 4), (0xD0, 4), (directory + 8, 8)):
        assert session.expressions.node(read(offset, size).expr).op == "load"
    header[directory + 14 * 8] = 1
    struct.pack_into("<I", header, directory - 4, 14)
    changed = Session(
        replace(profile, header=bytes(header)), ("function", 0x1200), 0x1200, Budget(20)
    )
    for offset, size in ((directory - 4, 4), (directory + 14 * 8, 8)):
        pointer = changed.cpu.constant(profile.base + offset)
        value = changed.cpu.read(changed.initial, pointer, size)
        assert changed.expressions.node(value.expr).op == "load"


@pytest.mark.parametrize("bitness", [32, 64])
def test_vm_header_checks_fold_while_original_entry_is_read_at_execution(bitness):
    a, c, bp, size, invoke = (
        (
            "rax",
            "rcx",
            "rbp",
            "qword",
            "sub rsp,0x20; call qword ptr [rsi+21]; add rsp,0x20",
        )
        if bitness == 64
        else ("eax", "ecx", "ebp", "dword", "call dword ptr [esi+13]")
    )
    body = (
        f"{invoke}; movzx ecx,word ptr [{a}]; cmp ecx,0x5a4d; jne bad; "
        f"mov ecx,[{a}+0x3c]; add {a},{c}; cmp dword ptr [{a}],0x4550; jne bad; "
        f"mov eax,[{a}+40]; mov [{bp}],{a}; jmp done; "
        f"bad: mov {size} ptr [{bp}],0; done: nop"
    )
    header = _bootstrap_pe(bitness)[:0x400]
    profile = replace(
        Profile.parse(
            template_image(bitness, handler=body, stream=struct.pack("<II", 1, 255))
        ),
        header=header,
    )
    graphs = compile_graphs(profile, (0x1200,), seconds=20)
    assert not any(block.end.kind == "branch" for block in graphs[0].blocks)
    program = generate(graphs, profile.base, 0xB000)
    for entry in (0x2345, 0x6789):
        changed = bytearray(header)
        struct.pack_into("<I", changed, 0xA8, entry)
        actual = execute(
            program.code,
            bitness,
            address=profile.base + program.rva,
            memory=[(profile.base, changed.hex())],
        )
        assert actual["registers"][0] == entry


@pytest.mark.parametrize("delta", [0, 0x28, 0x100])
def test_startup_bridge_proves_host_call_stack_cleanup_and_tail(delta):
    base = PEImage.parse(_bootstrap_pe(64)).image_base
    adjustment = (
        f"push qword ptr [rbp+128]; popfq; add qword ptr [rbp+32],{delta}; pushfq; pop qword ptr [rbp+128]; "
        if delta
        else ""
    )
    tail = (
        adjustment
        + f"mov rcx,[rbp+32]; sub rcx,8; mov rdx,{base + 0x1900}; mov [rcx],rdx; mov [rbp+32],rcx; "
        + restore_guest(64)
    )
    profile = Profile.parse(
        template_image(
            64,
            handler=call_guest(64, base + 0x1800),
            stream=struct.pack("<II", 1, 9),
            extra_handlers=((9, tail),),
            continuation=True,
        )
    )
    code = startup_bridge(profile, 0x1200, 0x2000)
    mapped = bytearray(0x2000)
    mapped[0x1200 : 0x1200 + len(code)] = code
    callee = assemble("add rax,5; ret", 64, base + 0x1800)
    mapped[0x1800 : 0x1800 + len(callee)] = callee
    mapped[0x1900] = 0xC3
    actual = execute(
        bytes(mapped),
        64,
        address=base,
        entry=base + 0x1200,
        registers={"0": 10},
        memory=[(0x20100000 + delta, (0x30000000).to_bytes(8, "little").hex())],
        returns=True,
    )
    assert actual["pc"] == 0x30000000
    assert actual["registers"][0] == 15
    assert actual["registers"][4] == 0x20100000 + delta + 8
    reference = execute(
        assemble(f"add rax,5; add rsp,{delta}; ret" if delta else "add rax,5; ret", 64),
        64,
        registers={"0": 10},
        memory=[(0x20100000 + delta, (0x30000000).to_bytes(8, "little").hex())],
        returns=True,
    )
    assert actual["registers"] == reference["registers"]
    assert (actual["flags"] ^ reference["flags"]) & 0x8D5 == 0


@pytest.mark.parametrize("bitness", [32, 64])
@pytest.mark.parametrize("instruction", ["mul", "imul", "div", "idiv"])
def test_guest_multiply_and_divide_emit_both_output_registers(bitness, instruction):
    width = bitness // 8
    a, c, d, bp = (
        ("rax", "rcx", "rdx", "rbp") if bitness == 64 else ("eax", "ecx", "edx", "ebp")
    )
    extension = (
        ("cqo" if bitness == 64 else "cdq")
        if instruction == "idiv"
        else f"xor {d},{d}"
        if instruction == "div"
        else "nop"
    )
    body = f"mov {a},[{bp}]; mov {c},[{bp}+{width}]; {extension}; {instruction} {c}; mov [{bp}],{a}; mov [{bp}+{2 * width}],{d}"
    profile = Profile.parse(
        template_image(bitness, handler=body, stream=struct.pack("<II", 1, 255))
    )
    program = generate(
        compile_graphs(profile, (0x1200,), seconds=20), profile.base, 0xB000
    )
    mask = (1 << bitness) - 1
    initial = (-25 if instruction in ("imul", "idiv") else 25) & mask
    actual = execute(
        program.code,
        bitness,
        address=profile.base + program.rva,
        registers={"0": initial, "1": 3},
    )
    reference = execute(
        assemble(f"{extension}; {instruction} {c}; ret", bitness),
        bitness,
        registers={"0": initial, "1": 3},
    )
    assert actual["registers"] == reference["registers"]
    assert actual["pc"] == 0x30000000


@pytest.mark.parametrize("bitness", [32, 64])
@pytest.mark.parametrize("body", ["ud2", "spin: jmp spin"])
def test_unsupported_or_repeating_handlers_do_not_publish_output(
    tmp_path, bitness, body
):
    source = tmp_path / "runtime.dll"
    source.write_bytes(
        template_image(bitness, handler=body, stream=struct.pack("<II", 1, 255))
    )
    output = tmp_path / "failed.bin"
    with pytest.raises(EnigmaFormatError):
        EnigmaService().devirtualize(source, 0x1200, output=output)
    assert not output.exists()
