"""Build a PE only from configuration fields and imports that fully verify."""

from __future__ import annotations

from dataclasses import replace
from hashlib import md5
import struct

from .enigma import EnigmaFormatError, PEImage
from .enigma_common import Idea, lz_decompress
from .enigma_loader import integer, take
from .enigma_unpack import (
    Configuration,
    ImportRecord,
    Recovered,
    _read_rva,
    parse_import_records,
    recovered_read,
)
from .pe_rebuild import (
    align,
    build_import_table,
    directory,
    import_records,
    rebuild_image,
)


def _resolve_operands(
    image: bytes,
    pe: PEImage,
    recovered: tuple[Recovered, ...],
    references: tuple[int, ...],
) -> tuple[int, ...]:
    if references[0] != 0:
        return references
    if pe.bitness != 32 or len(references) < 2:
        raise EnigmaFormatError("Unsupported indirect import references")
    slots = set()
    if len(set(references[1:])) != len(references) - 1:
        raise EnigmaFormatError("Duplicate import operand reference")
    for rva in references[1:]:
        operand = recovered_read(recovered, rva - 1, 5)
        if operand[0] != 0xA1:
            opcode = recovered_read(recovered, rva - 2, 2)
            if not (
                opcode in (b"\xff\x15", b"\xff\x25")
                or opcode[0] == 0x8B
                and opcode[1] & 0xC7 == 5
            ):
                raise EnigmaFormatError("Unrecognized import instruction operand")
        section = pe.section_for_rva(rva)
        if not section.characteristics & 0x20000000:
            raise EnigmaFormatError("Import operand is outside executable code")
        slot = integer(operand, 1) - pe.image_base
        if slot <= 0 or slot % 4:
            raise EnigmaFormatError("Invalid indirect IAT slot")
        recovered_read(recovered, slot, 4)
        slots.add(slot)
    return tuple(sorted(slots))


def recover_imports(
    image: bytes,
    pe: PEImage,
    configuration: Configuration,
    recovered: tuple[Recovered, ...],
) -> tuple[ImportRecord, ...]:
    context = configuration.context
    layout = configuration.layout
    if context is None or layout is None or layout.data is None:
        raise EnigmaFormatError(
            "Import reconstruction requires a projected configuration"
        )
    data_rva = integer(context, layout.data)
    first_size = next(
        (size for start, size in layout.copies if start == layout.data), 0
    )
    if first_size < 12:
        raise EnigmaFormatError(
            "Configuration does not identify an import descriptor block"
        )
    streams = set()
    fields = (
        (layout.data + 0x4C,)
        if pe.bitness == 64
        else range(layout.data + 4, layout.data + first_size - 11, 4)
    )
    for at in fields:
        offset, packed, expanded = struct.unpack("<III", take(context, at, 12))
        if not packed or not expanded or packed > len(image) or expanded > 0x1000000:
            continue
        try:
            ciphertext = _read_rva(image, pe, data_rva + offset, packed)
            raw = lz_decompress(
                Idea(bytes(16)).decrypt(ciphertext), expanded, strict=True
            )
        except EnigmaFormatError:
            continue
        streams.add(raw)
    if not streams:
        if pe.bitness == 64:
            descriptor = take(context, layout.data + 0x4C, 12)
            if any(descriptor):
                raise EnigmaFormatError("Import stream verification failed")
        elif any(take(context, layout.data + 4, first_size - 4)):
            raise EnigmaFormatError("No completely verified import stream was found")
        if import_records(image, pe):
            raise EnigmaFormatError(
                "Protected imports cannot be used as restored host imports"
            )
        return ()
    keys = {context[index : index + 16] for index in range(len(context) - 15)}
    results = set()
    for raw in streams:
        for key in keys:
            for flag_size in (1,) if pe.bitness == 64 else (1, 4):
                try:
                    symbols = parse_import_records(
                        raw,
                        key,
                        flag_size,
                        bitness=pe.bitness,
                        resolve=lambda references: _resolve_operands(
                            image, pe, recovered, references
                        ),
                    )
                    for symbol in symbols:
                        recovered_read(recovered, symbol.iat_rva, pe.bitness // 8)
                except EnigmaFormatError:
                    continue
                results.add(tuple(sorted(symbols, key=lambda symbol: symbol.iat_rva)))
    if len(results) != 1:
        raise EnigmaFormatError(
            "Import name/reference verification is missing or ambiguous"
        )
    symbols = results.pop()
    width = pe.bitness // 8
    occupied = {symbol.iat_rva for symbol in symbols}
    for at in range(symbols[0].iat_rva, symbols[-1].iat_rva + width, width):
        if at not in occupied and integer(
            recovered_read(recovered, at, width), 0, width
        ):
            raise EnigmaFormatError(
                "Unresolved API forwarding stub; executable output was withheld"
            )
    for index, symbol in enumerate(symbols):
        following = symbols[index + 1] if index + 1 < len(symbols) else None
        if (
            following is None
            or following.iat_rva != symbol.iat_rva + width
            or following.dll.casefold() != symbol.dll.casefold()
        ):
            if any(recovered_read(recovered, symbol.iat_rva + width, width)):
                raise EnigmaFormatError("Restored IAT group has no null terminator")
    return symbols


def rebuild(
    image: bytes, configuration: Configuration, recovered: tuple[Recovered, ...]
) -> bytes:
    pe = PEImage.parse(image)
    layout = configuration.layout
    context = configuration.context
    if layout is None or not layout.complete or context is None:
        raise EnigmaFormatError("Complete verified configuration layout is required")
    width = pe.bitness // 8
    entry_mode = integer(context, layout.entry)
    entry = integer(context, layout.entry + width)
    if entry_mode:
        cipher = layout.entry_cipher
        if cipher is None or pe.bitness != 32:
            raise EnigmaFormatError("Unsupported encoded entry mode")
        data_rva = integer(context, layout.data)
        source = data_rva + integer(context, cipher["offset"]) + cipher["bias"]
        key = md5(
            _read_rva(image, pe, source, integer(context, cipher["length"]))
        ).digest()
        plain = Idea(key).decrypt(take(context, layout.entry, 4))
        if md5(plain).digest() != take(context, cipher["digest"], 16):
            raise EnigmaFormatError("Original entry digest verification failed")
        entry = integer(plain, 0)
    flags = {
        descriptor.rva: descriptor.characteristics
        for descriptor in configuration.descriptors
        if descriptor.enabled
    }
    entry_section = pe.section_for_rva(entry)
    if not flags.get(entry_section.virtual_address, 0) & 0x20000000:
        raise EnigmaFormatError("Original entry is outside restored host code")
    if configuration.loader is not None:
        from .enigma_loader import runtime_records

        roots = runtime_records(configuration.loader).streams
        if any(entry <= rva <= entry + 32 for rva, _ in roots):
            raise EnigmaFormatError(
                "VM startup code generation is required before executable rebuilding"
            )
    symbols = recover_imports(image, pe, configuration, recovered)
    new_rva = align(
        max(
            section.virtual_address + max(section.virtual_size, section.raw_size)
            for section in pe.sections
        ),
        pe.section_alignment,
    )
    imports = build_import_table(symbols, new_rva, pe.bitness)
    payload = bytearray(imports.data)
    patches = list(imports.patches)
    directories = {
        1: (new_rva, imports.descriptor_size) if symbols else (0, 0),
        11: (0, 0),
        12: (0, 0),
    }

    def append(data: bytes, alignment: int = 4) -> int:
        payload.extend(bytes(align(len(payload), alignment) - len(payload)))
        rva = new_rva + len(payload)
        payload.extend(data)
        return rva

    def read_mapped(rva: int, size: int) -> bytes:
        section = pe.section_for_rva(rva)
        end = rva + size
        if end > section.virtual_address + max(section.virtual_size, section.raw_size):
            raise EnigmaFormatError("Restored mapped read crosses a section")
        for item in recovered:
            if item.rva <= rva and end <= item.rva + len(item.bytes):
                return item.bytes[rva - item.rva : end - item.rva]
        backed = max(0, min(size, section.raw_size - (rva - section.virtual_address)))
        return _read_rva(image, pe, rva, backed) + bytes(size - backed)

    fixups = []
    original_index = integer(context, layout.tls, width)
    directories[9] = (0, 0)
    if original_index:
        protected_rva, protected_size = directory(image, pe, 9)
        expected = 40 if width == 8 else 24
        if protected_size != expected:
            raise EnigmaFormatError("Protected TLS directory has an unexpected size")
        raw = bytearray(_read_rva(image, pe, protected_rva, expected))
        start, end, index, callbacks = (
            integer(raw, offset * width, width) for offset in range(4)
        )
        proxy_index = integer(context, layout.tls + width, width)
        if index - pe.image_base != proxy_index or end < start:
            raise EnigmaFormatError("TLS context and protected directory disagree")
        if (
            not flags.get(pe.section_for_rva(original_index).virtual_address, 0)
            & 0x80000000
        ):
            raise EnigmaFormatError(
                "Original TLS index is not in a writable restored section"
            )
        template = (
            read_mapped(start - pe.image_base, end - start) if end > start else b""
        )
        callback_values = []
        if callbacks:
            for offset in range(pe.size_of_image // width):
                value = integer(
                    _read_rva(
                        image, pe, callbacks - pe.image_base + offset * width, width
                    ),
                    0,
                    width,
                )
                if not value:
                    break
                callback_rva = value - pe.image_base
                if (
                    not flags.get(pe.section_for_rva(callback_rva).virtual_address, 0)
                    & 0x20000000
                ):
                    raise EnigmaFormatError(
                        "TLS callback still points to protected code"
                    )
                callback_values.append(value)
            else:
                raise EnigmaFormatError("Unterminated TLS callback list")
        callback_rva = append(
            b"".join(value.to_bytes(width, "little") for value in callback_values)
            + bytes(width),
            width,
        )
        fixups.extend(
            callback_rva + offset * width for offset in range(len(callback_values))
        )
        alignment_value = (integer(raw, expected - 4) >> 20) & 15
        template_rva = append(
            template, 1 << (alignment_value - 1) if alignment_value else width
        )
        for offset, rva in enumerate(
            (template_rva, template_rva + len(template), original_index, callback_rva)
        ):
            raw[offset * width : (offset + 1) * width] = (pe.image_base + rva).to_bytes(
                width, "little"
            )
        tls_rva = append(raw, width)
        fixups.extend(tls_rva + offset * width for offset in range(4))
        directories[9] = tls_rva, expected
    relocation_offset, packed, expanded = struct.unpack(
        "<III", take(context, layout.relocations, 12)
    )
    relocs = b""
    if packed:
        relocs = lz_decompress(
            _read_rva(
                image, pe, integer(context, layout.data) + relocation_offset, packed
            ),
            expanded,
            strict=True,
        )
        at = 0
        while at < len(relocs):
            page, size = struct.unpack("<II", take(relocs, at, 8))
            if size < 8 or size % 2:
                raise EnigmaFormatError("Invalid relocation block")
            raw = take(relocs, at + 8, size - 8)
            for (value,) in struct.iter_unpack("<H", raw):
                kind, offset = value >> 12, value & 0xFFF
                if kind not in (0, 10 if width == 8 else 3):
                    raise EnigmaFormatError("Unsupported relocation type")
                if kind:
                    read_mapped(page + offset, width)
            at += size
        pages: dict[int, set[int]] = {}
        for rva in fixups:
            pages.setdefault(rva & ~0xFFF, set()).add(
                ((10 if width == 8 else 3) << 12) | (rva & 0xFFF)
            )
        for page, values in sorted(pages.items()):
            values = sorted(values)
            if len(values) % 2:
                values.append(0)
            relocs += struct.pack("<II", page, 8 + len(values) * 2) + struct.pack(
                f"<{len(values)}H", *values
            )
    elif expanded:
        raise EnigmaFormatError("Missing compressed relocation payload")
    directories[5] = (append(relocs), len(relocs)) if relocs else (0, 0)
    if pe.bitness == 64:
        rva, size = directory(image, pe, 3)
        if size % 12:
            raise EnigmaFormatError("Invalid exception directory length")
        exceptions = bytearray()
        previous = 0
        for begin, end, unwind in struct.iter_unpack(
            "<III", _read_rva(image, pe, rva, size) if size else b""
        ):
            try:
                section = pe.section_for_rva(begin)
            except EnigmaFormatError:
                raise EnigmaFormatError(
                    "Exception function is outside the image"
                ) from None
            if section.virtual_address not in flags:
                continue
            if (
                begin < previous
                or begin >= end
                or end > section.virtual_address + section.virtual_size
                or not flags[section.virtual_address] & 0x20000000
            ):
                raise EnigmaFormatError("Invalid restored exception function")
            read_mapped(unwind, 4)
            previous = end
            exceptions.extend(struct.pack("<III", begin, end, unwind))
        directories[3] = (append(exceptions), len(exceptions)) if exceptions else (0, 0)
    sections = list(recovered)
    for rva, value in patches:
        matches = [
            index
            for index, item in enumerate(sections)
            if item.rva <= rva and rva + len(value) <= item.rva + len(item.bytes)
        ]
        if len(matches) != 1:
            raise EnigmaFormatError("Rebuilt IAT slot is outside the restored sections")
        index = matches[0]
        item = sections[index]
        at = rva - item.rva
        sections[index] = replace(
            item, bytes=item.bytes[:at] + value + item.bytes[at + len(value) :]
        )
        flags[item.rva] |= 0x80000000
    extra = ((".repair", new_rva, bytes(payload), 0xC0000040),) if payload else ()
    result = bytearray(
        rebuild_image(
            image,
            sections,
            entry_rva=entry,
            characteristics=flags,
            directories=directories,
            new_sections=extra,
        )
    )
    if not relocs:
        nt = integer(result, 0x3C)
        struct.pack_into("<H", result, nt + 22, integer(result, nt + 22, 2) | 1)
        struct.pack_into(
            "<H", result, nt + 24 + 70, integer(result, nt + 24 + 70, 2) & ~0x40
        )
        from .pe_rebuild import checksum

        struct.pack_into("<I", result, nt + 24 + 64, checksum(result))
    return bytes(result)
