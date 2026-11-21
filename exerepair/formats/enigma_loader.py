"""Read bounded runtime records and derive serialized configuration copies."""

from __future__ import annotations

from dataclasses import dataclass
import struct

from .enigma import EnigmaFormatError, PEImage
from .enigma_static import decoder
from .enigma_unpack import EnigmaLayout


def take(image: bytes, at: int, size: int) -> bytes:
    if at < 0 or size < 0 or at + size > len(image):
        raise EnigmaFormatError("Runtime record is outside the mapped image")
    return image[at : at + size]


def integer(image: bytes, at: int, width: int = 4) -> int:
    return int.from_bytes(take(image, at, width), "little")


@dataclass(frozen=True, slots=True)
class RuntimeRecords:
    bitness: int
    records: tuple[bytes, ...]
    streams: tuple[tuple[int, bytes], ...]
    handlers: tuple[tuple[int, bytes], ...]
    dispatcher: bytes
    patches: tuple[int, ...]
    record_offsets: tuple[int, ...] = ()
    stream_offsets: tuple[int, ...] = ()
    key: int = 0
    header: int = 0


def runtime_records(image: bytes) -> RuntimeRecords:
    pe = PEImage.parse(image)
    if len(image) < pe.size_of_image:
        raise EnigmaFormatError("Runtime must be an RVA-mapped DLL image")
    code = decoder(pe.bitness)
    header = None
    for instruction in code.disasm(
        take(image, pe.entry_rva, min(64, len(image) - pe.entry_rva)), pe.entry_rva
    ):
        operands = instruction.operands
        if (
            pe.bitness == 32
            and instruction.mnemonic == "push"
            and operands[0].type == 2
        ):
            header = operands[0].imm & 0xFFFFFFFF
            break
        if (
            pe.bitness == 64
            and instruction.mnemonic in ("mov", "movabs")
            and len(operands) == 2
            and operands[0].type == 1
            and instruction.reg_name(operands[0].reg) == "r8"
            and operands[1].type == 2
        ):
            header = operands[1].imm
        if instruction.mnemonic == "call":
            break
    if header is None:
        raise EnigmaFormatError("Runtime entry does not identify its record header")
    table = integer(image, header + 4)
    if table >= header or (header - table) % 4:
        raise EnigmaFormatError("Invalid runtime record pointer table")
    count = (header - table) // 4
    width = 88 if pe.bitness == 64 else 72
    if not 0 < count <= len(image) // 4:
        raise EnigmaFormatError("Invalid runtime record count")
    record_offsets = tuple(integer(image, table + index * 4) for index in range(count))
    records = tuple(take(image, offset, width) for offset in record_offsets)
    start = integer(image, header + 8)
    extent = integer(image, start)
    end = start + 4 + extent
    take(image, start, 4 + extent)
    stream_count, stream_size = struct.unpack("<II", take(image, start + 4, 8))
    if not 0 < stream_count <= extent // 8:
        raise EnigmaFormatError("Invalid VM stream count")
    at = start + 12
    streams = []
    stream_offsets = []
    roots = set()
    for _ in range(stream_count):
        rva, size = struct.unpack("<II", take(image, at, 8))
        at += 8
        if rva in roots or not size or at + size > end:
            raise EnigmaFormatError("Duplicate or out-of-bounds VM stream")
        roots.add(rva)
        stream_offsets.append(at)
        streams.append((rva, take(image, at, size)))
        at += size
    if at - start - 12 != stream_size:
        raise EnigmaFormatError("VM stream serialized length mismatch")
    count = integer(image, at)
    at += 4
    if count > (end - at) // 8:
        raise EnigmaFormatError("Invalid VM handler count")
    handlers = []
    ids = set()
    for _ in range(count):
        identifier, size = struct.unpack("<II", take(image, at, 8))
        at += 8
        if identifier in ids or not size or at + size > end:
            raise EnigmaFormatError("Duplicate or out-of-bounds VM handler")
        ids.add(identifier)
        handlers.append((identifier, take(image, at, size)))
        at += size
    patches = struct.unpack("<12I", take(image, at, 48))
    at += 48
    if patches[-1] == 0 or at + patches[-1] != end:
        raise EnigmaFormatError("Invalid VM dispatcher extent")
    pointer_width = pe.bitness // 8
    if any(offset + pointer_width > patches[-1] for offset in patches[:9]) or any(
        offset >= patches[-1] for offset in patches[9:11]
    ):
        raise EnigmaFormatError("VM dispatcher patch exceeds its buffer")
    dispatcher = take(image, at, patches[-1])
    if pe.bitness == 64 and any(
        integer(dispatcher, offset, 8) != 0xC0DEC0DEC0DEC0DE for offset in patches[:9]
    ):
        raise EnigmaFormatError("Unexpected VM dispatcher patch placeholder")
    return RuntimeRecords(
        pe.bitness,
        records,
        tuple(streams),
        tuple(handlers),
        dispatcher,
        tuple(patches),
        record_offsets,
        tuple(stream_offsets),
        integer(image, header),
        header,
    )


def _copy_groups(image: bytes, runtime: RuntimeRecords) -> tuple[tuple[int, int], ...]:
    records = runtime.records
    wide = runtime.bitness == 64
    code = decoder(runtime.bitness)
    groups: list[list[tuple[int, int]]] = []
    previous = -100
    for index in range(5, len(records)):
        current = records[index]
        if integer(current, 0) != 0x60 or integer(current, 16 if wide else 12) != 0x90:
            continue
        target = integer(current, 32 if wide else 28, 8 if wide else 4)
        if wide and target >> 32 != 1:
            continue
        target &= 0xFFFFFFFF
        if target >= len(image):
            continue
        instructions = list(
            code.disasm(image[target : target + (40 if wide else 104)], target)
        )
        if wide:
            pairs = list(zip(instructions, instructions[1:]))
            copy = any(
                left.mnemonic == right.mnemonic == "mov"
                and left.op_str == "rax, rcx"
                and right.op_str == "rcx, rdx"
                for left, right in pairs
            )
        else:
            copy = bool(
                instructions
                and instructions[0].mnemonic == "xchg"
                and instructions[0].op_str in ("eax, edx", "edx, eax")
            )
            calls = [
                instruction.operands[0].imm
                for instruction in instructions[:3]
                if instruction.mnemonic == "call" and instruction.operands[0].type == 2
            ]
            if copy and len(calls) == 1 and 0 <= calls[0] < len(image):
                body = list(code.disasm(image[calls[0] : calls[0] + 104], calls[0]))
                copy = any(
                    instruction.mnemonic == "rep movsb" for instruction in body
                ) and any(instruction.mnemonic == "rep movsd" for instruction in body)
            else:
                copy = False
        if not copy:
            continue
        size, destination, length, source = (
            records[index - offset] for offset in (5, 3, 2, 1)
        )
        if wide:
            shape = (
                integer(size, 0) == 0x52
                and integer(size, 16) == 0x8D
                and integer(size, 20) == 0x3A
                and integer(size, 40) == 0x8F
                and integer(destination, 0) == 0x51
                and integer(destination, 16) == 0x8C
                and integer(destination, 20) == 0x36
                and integer(destination, 40) == 0x8D
                and integer(destination, 44) == 0x35
                and integer(length, 0) == 0x52
                and integer(length, 20) == 0x2D
                and integer(length, 40) == 0x8D
                and integer(length, 56, 8) == integer(size, 32, 8)
                and integer(source, 0) == 0x52
                and integer(source, 20) == 0x37
                and integer(source, 40) == 0x8D
                and integer(source, 44) == 0x3A
            )
            extent = integer(size, 56, 8)
            offset = integer(destination, 56, 8)
        else:
            shape = (
                integer(size, 0) == 0x52
                and integer(size, 12) == 0x8C
                and integer(size, 16) == 0x28
                and integer(size, 32) == 0x8F
                and integer(destination, 0) == 0x4D
                and integer(destination, 12) == 0x8C
                and integer(destination, 16) == 0x25
                and integer(destination, 32) == 0x8F
                and integer(length, 0) == 0x52
                and integer(length, 16) == 0x26
                and integer(length, 32) == 0x8C
                and integer(length, 36) == 0x28
                and integer(source, 0) == 0x52
                and integer(source, 16) == 0x27
                and integer(source, 32) == 0x8C
                and integer(source, 36) == 0x2B
            )
            extent = integer(size, 48)
            offset = integer(destination, 48)
        if not shape or extent < 8 or offset == 0 or offset + extent > 0x1000000:
            continue
        if index - previous != (8 if wide else 7):
            groups.append([])
        groups[-1].append((offset, extent))
        previous = index
    groups = [
        group
        for group in groups
        if len(group) >= 3
        and all(left[0] + left[1] <= right[0] for left, right in zip(group, group[1:]))
        and group[-1][1] > max(size for _, size in group[:-1])
    ]
    if len(groups) != 1:
        raise EnigmaFormatError(
            "Cannot uniquely derive the serialized configuration reader; provide --enigma-layout"
        )
    return tuple(groups[0])


def loader_layout(image: bytes) -> EnigmaLayout:
    runtime = runtime_records(image)
    from .enigma_layout import derive_layout

    return derive_layout(image, runtime)


def scan_entries(image: bytes) -> tuple[int, ...]:
    from .enigma_static import extract_runtime

    pe = PEImage.parse(image)
    nt = integer(image, 0x3C)
    if not integer(image, nt + 22, 2) & 0x2000:
        image = extract_runtime(image)
    runtime = runtime_records(image)
    if runtime.bitness != pe.bitness:
        raise EnigmaFormatError("VM runtime architecture differs from the input")
    return tuple(sorted(rva for rva, _ in runtime.streams))
