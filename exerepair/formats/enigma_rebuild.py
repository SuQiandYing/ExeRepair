"""Build a PE only from configuration fields and imports that fully verify."""

from __future__ import annotations

from dataclasses import replace
from hashlib import md5
import struct

from .enigma import EnigmaFormatError, PEImage
from .enigma_common import Idea, lz_decompress
from .enigma_loader import integer, take
from .enigma_layout import ImportFields, Tokens, decode, engine_rva, wide_hooks
from .enigma_unpack import (
    Configuration,
    ImportRecord,
    Recovered,
    _read_rva,
    parse_import_records,
)
from .pe_rebuild import (
    align,
    build_import_table,
    directory,
    import_records,
    rebuild_image,
)


def mapped_read(
    image: bytes, pe: PEImage, recovered: tuple[Recovered, ...], rva: int, size: int
) -> bytes:
    section = pe.section_for_rva(rva)
    end = rva + size
    if (
        size < 0
        or end > pe.size_of_image
        or end > section.virtual_address + max(section.virtual_size, section.raw_size)
    ):
        raise EnigmaFormatError("Restored mapped read crosses a section")
    backed = max(0, min(size, section.raw_size - (rva - section.virtual_address)))
    data = bytearray(
        (_read_rva(image, pe, rva, backed) if backed else b"") + bytes(size - backed)
    )
    for item in recovered:
        start, stop = max(rva, item.rva), min(end, item.rva + len(item.bytes))
        if start < stop:
            data[start - rva : stop - rva] = item.bytes[
                start - item.rva : stop - item.rva
            ]
    return bytes(data)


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
        operand = mapped_read(image, pe, recovered, rva - 1, 5)
        if operand[0] != 0xA1:
            opcode = mapped_read(image, pe, recovered, rva - 2, 2)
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
        mapped_read(image, pe, recovered, slot, 4)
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
    runtime = None
    tokens = None
    fields = None
    if layout.imports is not None:
        fields = ImportFields(**layout.imports)
    elif configuration.loader is not None:
        from .enigma_loader import runtime_records

        runtime = runtime_records(configuration.loader)
        if pe.bitness == 32:
            tokens = Tokens(configuration.loader, runtime)
            fields = tokens.import_fields(layout.data, layout.entry, len(context))
    streams = set()
    buffer_keys = {bytes(16)}
    if fields is not None and fields.license_key is not None:
        buffer_keys.add(take(context, fields.license_key, 16))
    fields = (
        (fields, (fields.descriptor,))
        if fields is not None
        else (
            None,
            (layout.data + 0x4C,)
            if pe.bitness == 64
            else range(layout.data + 4, layout.data + first_size - 11, 4),
        )
    )
    specification, descriptor_fields = fields
    for at in descriptor_fields:
        offset, packed, expanded = struct.unpack("<III", take(context, at, 12))
        if not packed or not expanded or packed > len(image):
            continue
        for buffer_key in buffer_keys:
            try:
                ciphertext = _read_rva(image, pe, data_rva + offset, packed)
                raw = lz_decompress(
                    Idea(buffer_key).decrypt(ciphertext), expanded, strict=True
                )
            except EnigmaFormatError:
                continue
            streams.add(raw)
    if not streams:
        if specification is not None or pe.bitness == 64:
            descriptor = take(
                context,
                specification.descriptor
                if specification is not None
                else layout.data + 0x4C,
                12,
            )
            if any(descriptor):
                raise EnigmaFormatError("Import stream verification failed")
        elif any(take(context, layout.data + 4, first_size - 4)):
            raise EnigmaFormatError("No completely verified import stream was found")
        if import_records(image, pe):
            raise EnigmaFormatError(
                "Protected imports cannot be used as restored host imports"
            )
        return ()
    if specification is not None:
        if specification.name_key == 0 or context[specification.name_key - 1] < 16:
            raise EnigmaFormatError("Import name key is too short")
        keys = {take(context, specification.name_key, 16)}
    else:
        keys = {context[index : index + 16] for index in range(len(context) - 15)}
    results = set()
    for raw in streams:
        for key in keys:
            for flag_size in (
                (specification.flag_size,)
                if specification is not None
                else (1,)
                if pe.bitness == 64
                else (1, 4)
            ):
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
                        mapped_read(
                            image, pe, recovered, symbol.iat_rva, pe.bitness // 8
                        )
                except EnigmaFormatError:
                    continue
                results.add(tuple(sorted(symbols, key=lambda symbol: symbol.iat_rva)))
    if len(results) != 1:
        raise EnigmaFormatError(
            "Import name/reference verification is missing or ambiguous"
        )
    symbols = list(results.pop())
    if not symbols:
        return ()
    width = pe.bitness // 8
    occupied = {symbol.iat_rva for symbol in symbols}
    hooks = None
    for at in range(symbols[0].iat_rva, symbols[-1].iat_rva + width, width):
        value = integer(mapped_read(image, pe, recovered, at, width), 0, width)
        if at in occupied or value == 0:
            continue
        loader = configuration.loader
        if loader is None:
            raise EnigmaFormatError(
                "API forwarding recovery requires the runtime image"
            )
        if runtime is None:
            from .enigma_loader import runtime_records

            runtime = runtime_records(loader)
        stub = value - pe.image_base - engine_rva(pe, loader)
        if not 0 <= stub < len(loader):
            raise EnigmaFormatError("IAT forwarding stub is outside runtime")
        if pe.bitness == 32:
            tokens = tokens or Tokens(loader, runtime)
            hooks = tokens.hooks() if hooks is None else hooks
            identifier = tokens.stub_token(stub)
        else:
            hooks = wide_hooks(loader, runtime) if hooks is None else hooks
            seen = set()
            identifier = stub
            while identifier not in hooks:
                if identifier in seen:
                    raise EnigmaFormatError("Cyclic x64 API forwarding stub")
                seen.add(identifier)
                code = decode(loader, identifier, 64, 5)
                if (
                    not code
                    or code[0].mnemonic != "jmp"
                    or code[0].operands[0].type != 2
                ):
                    raise EnigmaFormatError(
                        "Unsupported x64 API forwarding instruction"
                    )
                identifier = code[0].operands[0].imm
        if identifier not in hooks:
            raise EnigmaFormatError("API forwarding stub is not registered")
        dll, name = hooks[identifier]
        symbols.append(ImportRecord(dll, name, None, at))
    symbols.sort(key=lambda symbol: symbol.iat_rva)
    for index, symbol in enumerate(symbols):
        following = symbols[index + 1] if index + 1 < len(symbols) else None
        if (
            following is None
            or following.iat_rva != symbol.iat_rva + width
            or following.dll.casefold() != symbol.dll.casefold()
        ):
            if any(mapped_read(image, pe, recovered, symbol.iat_rva + width, width)):
                raise EnigmaFormatError("Restored IAT group has no null terminator")
    return tuple(symbols)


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
    cipher = layout.entry_cipher
    if cipher is not None:
        if pe.bitness != 32:
            raise EnigmaFormatError("Encoded entry consumer has the wrong architecture")
        data_rva = integer(context, layout.data)
        source = data_rva + integer(context, cipher["offset"]) + cipher["bias"]
        key = md5(
            _read_rva(image, pe, source, integer(context, cipher["length"]))
        ).digest()
        if key != take(context, cipher["digest"], 16):
            raise EnigmaFormatError("Original entry digest verification failed")
        entry = integer(Idea(key).decrypt(take(context, layout.entry, 4)), 0)
        entry_mode = 0
    elif entry_mode == 0:
        entry = integer(context, layout.entry + 8)
    elif entry_mode == 2 and pe.bitness == 32:
        entry = integer(context, layout.entry + 4) - 5
    else:
        raise EnigmaFormatError("Unsupported original entry protection mode")
    host_limit = (
        engine_rva(pe, configuration.loader)
        if configuration.loader is not None
        else pe.size_of_image
    )
    host = tuple(
        section for section in pe.sections if section.virtual_address < host_limit
    )
    if not host:
        raise EnigmaFormatError("No retained host sections")
    flags = {}
    host_rvas = {section.virtual_address for section in host}
    for descriptor in configuration.descriptors:
        if descriptor.rva == 0:
            break
        if descriptor.rva in flags or descriptor.rva not in host_rvas:
            raise EnigmaFormatError("Invalid or duplicate host section descriptor")
        flags[descriptor.rva] = descriptor.characteristics
    entry_section = pe.section_for_rva(entry)
    if (
        entry >= host_limit
        or not flags.get(entry_section.virtual_address, entry_section.characteristics)
        & 0x20000000
    ):
        raise EnigmaFormatError("Original entry is outside restored host code")
    roots = ()
    if configuration.loader is not None:
        from .enigma_loader import runtime_records

        roots = tuple(
            rva
            for rva, _ in runtime_records(configuration.loader).streams
            if rva < host_limit
        )
        if entry_mode == 2 and (
            entry not in roots
            or integer(context, layout.entry + 8) != host_limit + layout.trampoline
        ):
            raise EnigmaFormatError(
                "Protected entry does not identify its VM trampoline"
            )
    symbols = recover_imports(image, pe, configuration, recovered)
    new_rva = align(
        max(
            section.virtual_address + max(section.virtual_size, section.raw_size)
            for section in host
        ),
        pe.section_alignment,
    )
    imports = build_import_table(symbols, new_rva, pe.bitness)
    payload = bytearray(imports.data)
    patches = list(imports.patches)
    directories = {index: (0, 0) for index in range(16)}
    directories[1] = (new_rva, imports.descriptor_size) if symbols else (0, 0)
    resource = directory(image, pe, 2)
    if resource[0] and resource[0] + resource[1] > host_limit:
        raise EnigmaFormatError("Resource directory is outside the host image")
    directories[2] = resource
    if symbols:
        directories[12] = (
            symbols[0].iat_rva,
            symbols[-1].iat_rva + width * 2 - symbols[0].iat_rva,
        )

    def append(data: bytes, alignment: int = 4) -> int:
        payload.extend(bytes(align(len(payload), alignment) - len(payload)))
        rva = new_rva + len(payload)
        payload.extend(data)
        return rva

    def read_mapped(rva: int, size: int) -> bytes:
        return mapped_read(image, pe, recovered, rva, size)

    fixups = []
    native_patches = []
    native_code = False
    if roots and (entry_mode == 2 or pe.bitness == 64):
        from .enigma_vm import Profile, compile_graphs
        from .enigma_codegen import generate

        profile = Profile(
            configuration.loader,
            runtime_records(configuration.loader),
            pe.image_base,
            host_limit,
            image[: pe.size_of_headers],
        )
        if pe.bitness == 32:
            offset = align(len(payload), 16)
            program = generate(
                compile_graphs(profile, roots), pe.image_base, new_rva + offset
            )
            payload.extend(bytes(offset - len(payload)))
            payload.extend(program.code)
            fixups.extend(program.relocations)
            for root in roots:
                target = program.entries["function", root]
                native_patches.append(
                    (
                        root,
                        b"\xe9" + struct.pack("<I", (target - root - 5) & 0xFFFFFFFF),
                    )
                )
            native_code = True
        else:
            from .enigma_vm import startup_bridge

            for root in roots:
                if not entry <= root <= entry + 32:
                    raise EnigmaFormatError(
                        "x64 VM root is outside the startup prologue"
                    )
                call = read_mapped(root, 5)
                instruction = next(iter(decode(call, 0, 64, 5)), None)
                if (
                    instruction is None
                    or instruction.mnemonic != "call"
                    or instruction.operands[0].type != 2
                ):
                    raise EnigmaFormatError("x64 startup root has no runtime call")
                native_patches.append((root, startup_bridge(profile, root, host_limit)))
    original_index = integer(context, layout.tls, width)
    directories[9] = (0, 0)
    if original_index:
        protected_rva, protected_size = directory(image, pe, 9)
        expected = 40 if width == 8 else 24
        if protected_size < expected or width == 8 and protected_size != expected:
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
            if page == size == 0 and width == 4:
                if any(relocs[at:]):
                    raise EnigmaFormatError("Nonzero relocation padding")
                relocs = relocs[:at]
                break
            if size < 8 or size % 2:
                raise EnigmaFormatError("Invalid relocation block")
            raw = take(relocs, at + 8, size - 8)
            for (value,) in struct.iter_unpack("<H", raw):
                kind, offset = value >> 12, value & 0xFFF
                if kind not in (0, 10 if width == 8 else 3):
                    raise EnigmaFormatError("Unsupported relocation type")
                if kind:
                    if page + offset + width > host_limit:
                        raise EnigmaFormatError("Relocation points outside host image")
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
            if begin >= host_limit:
                continue
            if (
                begin < previous
                or begin >= end
                or end > section.virtual_address + section.virtual_size
                or not flags.get(section.virtual_address, section.characteristics)
                & 0x20000000
                or unwind >= host_limit
            ):
                raise EnigmaFormatError("Invalid restored exception function")
            read_mapped(unwind, 4)
            previous = end
            exceptions.extend(struct.pack("<III", begin, end, unwind))
        for root, code in native_patches:
            if not any(
                begin <= root and root + len(code) <= end
                for begin, end, _ in struct.iter_unpack("<III", exceptions)
            ):
                raise EnigmaFormatError(
                    "Native startup patch crosses its unwind function"
                )
        if exceptions:
            candidates = [
                descriptor.rva
                for descriptor in configuration.descriptors
                if descriptor.enabled
                and descriptor.packed_size == 0
                and descriptor.characteristics == 0x40000040
                and descriptor.expanded_size
                == align(len(exceptions), pe.file_alignment)
            ]
            if len(candidates) > 1:
                raise EnigmaFormatError("Ambiguous original exception section")
            if candidates:
                native_patches.append((candidates[0], bytes(exceptions)))
                directories[3] = candidates[0], len(exceptions)
            else:
                directories[3] = append(exceptions), len(exceptions)
    sections = [item for item in recovered if item.rva in host_rvas]
    for rva, value in patches + native_patches:
        section = pe.section_for_rva(rva)
        if section.virtual_address not in host_rvas or rva + len(
            value
        ) > section.virtual_address + max(section.virtual_size, section.raw_size):
            raise EnigmaFormatError("Native/import patch crosses a host section")
        matches = [
            index
            for index, item in enumerate(sections)
            if item.rva == section.virtual_address
        ]
        if not matches:
            data = read_mapped(
                section.virtual_address,
                max(section.raw_size, rva + len(value) - section.virtual_address),
            )
            sections.append(Recovered(section.virtual_address, data))
            matches = [len(sections) - 1]
        if len(matches) != 1:
            raise EnigmaFormatError("Ambiguous restored patch section")
        index = matches[0]
        item = sections[index]
        at = rva - item.rva
        if at + len(value) > len(item.bytes):
            item = replace(
                item,
                bytes=item.bytes
                + read_mapped(
                    item.rva + len(item.bytes), at + len(value) - len(item.bytes)
                ),
            )
        sections[index] = replace(
            item, bytes=item.bytes[:at] + value + item.bytes[at + len(value) :]
        )
        if any(patch_rva == rva for patch_rva, _ in imports.patches):
            flags[item.rva] = (
                flags.get(item.rva, pe.section_for_rva(item.rva).characteristics)
                | 0x80000000
            )
    extra = (
        (
            (
                ".repair",
                new_rva,
                bytes(payload),
                0xE0000060 if native_code else 0xC0000040,
            ),
        )
        if payload
        else ()
    )
    result = bytearray(
        rebuild_image(
            image,
            sections,
            entry_rva=entry,
            characteristics=flags,
            directories=directories,
            new_sections=extra,
            retained_rvas=host_rvas,
        )
    )
    nt = integer(result, 0x3C)
    attributes = integer(result, nt + 22, 2)
    struct.pack_into(
        "<H", result, nt + 22, attributes & ~1 if relocs else attributes | 1
    )
    incompatible = 0x4040 if width == 4 else 0x4000 if relocs else 0x4060
    struct.pack_into(
        "<H", result, nt + 24 + 70, integer(result, nt + 24 + 70, 2) & ~incompatible
    )
    from .pe_rebuild import checksum

    struct.pack_into("<I", result, nt + 24 + 64, checksum(result))
    return bytes(result)
