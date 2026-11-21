"""PE import inspection, checksum calculation and section-aware image writing."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
import struct

from .enigma import EnigmaFormatError, PEImage
from .enigma_unpack import ImportRecord, Recovered, _read_rva


def _headers(image: bytes) -> tuple[int, int, int]:
    nt = struct.unpack_from("<I", image, 0x3C)[0]
    optional = nt + 24
    table = optional + struct.unpack_from("<H", image, nt + 20)[0]
    return nt, optional, table


def align(value: int, boundary: int) -> int:
    if boundary <= 0 or boundary & (boundary - 1):
        raise EnigmaFormatError("Invalid PE alignment")
    return (value + boundary - 1) & -boundary


def directory(image: bytes, pe: PEImage, index: int) -> tuple[int, int]:
    if not 0 <= index < 16:
        raise ValueError("PE data directory index must be between 0 and 15")
    _, optional, table = _headers(image)
    start = optional + (112 if pe.bitness == 64 else 96)
    count_at = start - 4
    if count_at + 4 > table:
        return 0, 0
    count = struct.unpack_from("<I", image, count_at)[0]
    if index >= count:
        return 0, 0
    at = start + index * 8
    if at + 8 > table:
        raise EnigmaFormatError("Truncated PE data directory")
    return struct.unpack_from("<II", image, at)


def _string(image: bytes, pe: PEImage, rva: int) -> str:
    result = bytearray()
    for index in range(65536):
        byte = _read_rva(image, pe, rva + index, 1)[0]
        if byte == 0:
            if not result:
                raise EnigmaFormatError("Empty PE import name")
            try:
                return result.decode("ascii")
            except UnicodeDecodeError as error:
                raise EnigmaFormatError("Non-ASCII PE import name") from error
        result.append(byte)
    raise EnigmaFormatError("Unterminated PE import name")


def import_records(image: bytes, pe: PEImage | None = None) -> tuple[ImportRecord, ...]:
    pe = pe or PEImage.parse(image)
    start, extent = directory(image, pe, 1)
    if not start and not extent:
        return ()
    if not start or extent < 20:
        raise EnigmaFormatError("Invalid PE import directory")
    result = []
    width = pe.bitness // 8
    flag = 1 << (pe.bitness - 1)
    slots = set()
    for descriptor_at in range(start, start + extent - 19, 20):
        descriptor = struct.unpack("<IIIII", _read_rva(image, pe, descriptor_at, 20))
        if not any(descriptor):
            return tuple(result)
        original, _, _, name, iat = descriptor
        if not name or not iat or iat % width or (original and original % width):
            raise EnigmaFormatError("Incomplete PE import descriptor")
        dll = _string(image, pe, name)
        lookup = original or iat
        for index in range(pe.size_of_image // width):
            value = int.from_bytes(
                _read_rva(image, pe, lookup + index * width, width), "little"
            )
            if value == 0:
                break
            slot = iat + index * width
            _read_rva(image, pe, slot, width)
            if slot in slots:
                raise EnigmaFormatError("Duplicate PE import slot")
            slots.add(slot)
            if value & flag:
                if value & ~(flag | 0xFFFF):
                    raise EnigmaFormatError("Invalid PE import ordinal")
                result.append(ImportRecord(dll, None, value & 0xFFFF, slot))
            else:
                result.append(
                    ImportRecord(dll, _string(image, pe, value + 2), None, slot)
                )
        else:
            raise EnigmaFormatError("Unterminated PE import lookup table")
    raise EnigmaFormatError("Unterminated PE import descriptor table")


def imported_names(image: bytes, pe: PEImage | None = None) -> dict[int, str]:
    pe = pe or PEImage.parse(image)
    return {
        pe.image_base + record.iat_rva: record.name
        for record in import_records(image, pe)
        if record.name is not None
    }


def checksum(image: bytes) -> int:
    PEImage.parse(image)
    _, optional, _ = _headers(image)
    skip = optional + 64
    total = 0
    for index in range(0, len(image), 2):
        if skip <= index < skip + 4:
            continue
        word = image[index] | ((image[index + 1] if index + 1 < len(image) else 0) << 8)
        total += word
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + len(image)) & 0xFFFFFFFF


@dataclass(frozen=True, slots=True)
class ImportTable:
    data: bytes
    patches: tuple[tuple[int, bytes], ...]
    descriptor_size: int


def build_import_table(
    records: Iterable[ImportRecord], rva: int, bitness: int
) -> ImportTable:
    if bitness not in (32, 64):
        raise ValueError("Import pointer width must be 32 or 64")
    records = sorted(records, key=lambda record: record.iat_rva)
    if not records:
        return ImportTable(b"", (), 0)
    width = bitness // 8
    slots = set()
    groups: list[list[ImportRecord]] = []
    for record in records:
        if record.iat_rva <= 0 or record.iat_rva % width or record.iat_rva in slots:
            raise EnigmaFormatError("Invalid or duplicate IAT slot")
        slots.add(record.iat_rva)
        if record.name is not None and record.ordinal is not None:
            raise EnigmaFormatError("Import cannot have both a name and an ordinal")
        if (
            groups
            and groups[-1][-1].iat_rva + width == record.iat_rva
            and groups[-1][-1].dll.casefold() == record.dll.casefold()
        ):
            groups[-1].append(record)
        else:
            groups.append([record])
    descriptor_size = (len(groups) + 1) * 20
    payload = bytearray(descriptor_size)
    patches: dict[int, bytes] = {}

    def string(text: str) -> int:
        if not text or "\0" in text:
            raise EnigmaFormatError("Invalid import string")
        result = rva + len(payload)
        try:
            encoded = text.encode("ascii")
        except UnicodeEncodeError as error:
            raise EnigmaFormatError("Non-ASCII import string") from error
        payload.extend(encoded + b"\0")
        return result

    for index, group in enumerate(groups):
        dll = string(group[0].dll)
        thunks = []
        for record in group:
            if record.name is not None:
                payload.extend(bytes(align(len(payload), 2) - len(payload)))
                thunk = rva + len(payload)
                payload.extend(b"\0\0")
                string(record.name)
            elif record.ordinal is not None and 0 <= record.ordinal <= 0xFFFF:
                thunk = (1 << (bitness - 1)) | record.ordinal
            else:
                raise EnigmaFormatError("Import has neither a name nor a valid ordinal")
            encoded = thunk.to_bytes(width, "little")
            thunks.append(encoded)
            patches[record.iat_rva] = encoded
        terminator = group[-1].iat_rva + width
        if terminator in slots:
            raise EnigmaFormatError("IAT DLL groups have no space for null termination")
        patches[terminator] = bytes(width)
        payload.extend(bytes(align(len(payload), width) - len(payload)))
        lookup = rva + len(payload)
        payload.extend(b"".join(thunks) + bytes(width))
        struct.pack_into(
            "<IIIII", payload, index * 20, lookup, 0, 0, dll, group[0].iat_rva
        )
    return ImportTable(bytes(payload), tuple(sorted(patches.items())), descriptor_size)


def rebuild_image(
    image: bytes,
    recovered: Iterable[Recovered],
    *,
    entry_rva: int,
    characteristics: dict[int, int] | None = None,
    imports: Iterable[ImportRecord] | None = None,
    directories: dict[int, tuple[int, int]] | None = None,
    new_sections: Iterable[tuple[str, int, bytes, int]] = (),
    retained_rvas: set[int] | None = None,
) -> bytes:
    """Reallocate raw sections while retaining virtual addresses and PE metadata.

    TLS, relocation and exception directories are preserved unless the caller
    supplies verified replacements. Certificate data is invalid after rebuilding.
    """
    pe = PEImage.parse(image)
    nt, optional, table = _headers(image)
    if pe.section_alignment < pe.file_alignment or pe.section_alignment & (
        pe.section_alignment - 1
    ):
        raise EnigmaFormatError("Invalid image section alignment")
    headers = bytearray(image[: pe.size_of_headers])
    sections = []
    replacements = {}
    for item in recovered:
        if item.rva in replacements:
            raise EnigmaFormatError("Duplicate recovered section")
        section = pe.section_for_rva(item.rva)
        if section.virtual_address != item.rva:
            raise EnigmaFormatError("Recovered section does not start at a section RVA")
        replacements[item.rva] = bytes(item.bytes)
    flags = characteristics or {}
    for section in pe.sections:
        if retained_rvas is not None and section.virtual_address not in retained_rvas:
            continue
        data = replacements.get(section.virtual_address)
        if data is None:
            data = image[section.raw_offset : section.raw_offset + section.raw_size]
        virtual_size = max(section.virtual_size, len(data))
        sections.append(
            [
                section.name,
                section.virtual_address,
                virtual_size,
                bytearray(data),
                flags.get(section.virtual_address, section.characteristics),
            ]
        )
    for left, right in zip(
        sorted(sections, key=lambda item: item[1]),
        sorted(sections, key=lambda item: item[1])[1:],
    ):
        if left[2] and left[1] + left[2] > right[1] and right[2]:
            raise EnigmaFormatError("Expanded virtual sections overlap")
    updates = dict(directories or {})
    if imports is not None:
        imports = tuple(imports)
        new_rva = align(
            max(section[1] + section[2] for section in sections), pe.section_alignment
        )
        new_imports = build_import_table(imports, new_rva, pe.bitness)
        if new_imports.data:
            for rva, replacement in new_imports.patches:
                matches = [
                    section
                    for section in sections
                    if section[1] <= rva
                    and rva + len(replacement) <= section[1] + len(section[3])
                ]
                if len(matches) != 1:
                    raise EnigmaFormatError("IAT patch is outside recovered file data")
                target = matches[0]
                at = rva - target[1]
                target[3][at : at + len(replacement)] = replacement
                target[4] |= 0x80000000
            sections.append(
                [
                    ".imports",
                    new_rva,
                    len(new_imports.data),
                    bytearray(new_imports.data),
                    0xC0000040,
                ]
            )
            updates[1] = new_rva, new_imports.descriptor_size
            updates[11] = (0, 0)
            updates[12] = (0, 0)
        else:
            updates[1] = (0, 0)
    for name, rva, data, section_flags in new_sections:
        if (
            not name
            or len(name.encode("ascii")) > 8
            or not data
            or rva % pe.section_alignment
        ):
            raise EnigmaFormatError("Invalid additional PE section")
        if any(rva < old[1] + old[2] and old[1] < rva + len(data) for old in sections):
            raise EnigmaFormatError("Additional section overlaps the image")
        sections.append([name, rva, len(data), bytearray(data), section_flags])
    entry_section = next(
        (
            section
            for section in sections
            if section[1] <= entry_rva < section[1] + section[2]
        ),
        None,
    )
    if entry_section is None or not entry_section[4] & 0x20000000:
        raise EnigmaFormatError("Restored entry is outside executable sections")
    required_headers = align(table + len(sections) * 40, pe.file_alignment)
    if required_headers > len(headers):
        first_rva = min(section[1] for section in sections if section[2])
        if required_headers > first_rva:
            raise EnigmaFormatError("Expanded PE headers would overlap mapped sections")
        headers.extend(bytes(required_headers - len(headers)))
        struct.pack_into("<I", headers, optional + 60, required_headers)
    directory_start = optional + (112 if pe.bitness == 64 else 96)
    updates = {**updates, 4: (0, 0), 6: (0, 0)}
    for index, (rva, size) in updates.items():
        if not 0 <= index < 16 or not 0 <= rva < 1 << 32 or not 0 <= size < 1 << 32:
            raise EnigmaFormatError("Invalid output data directory")
        if directory_start + index * 8 + 8 > table:
            raise EnigmaFormatError("Missing output data directory capacity")
        struct.pack_into("<II", headers, directory_start + index * 8, rva, size)
    count = struct.unpack_from("<I", headers, directory_start - 4)[0]
    struct.pack_into("<I", headers, directory_start - 4, max(count, max(updates) + 1))
    old_table_end = table + len(pe.sections) * 40
    headers[table:old_table_end] = bytes(old_table_end - table)
    struct.pack_into("<H", headers, nt + 6, len(sections))
    struct.pack_into("<II", headers, nt + 12, 0, 0)
    struct.pack_into("<I", headers, optional + 16, entry_rva)
    struct.pack_into(
        "<I",
        headers,
        optional + 56,
        align(
            max(section[1] + section[2] for section in sections), pe.section_alignment
        ),
    )
    output = bytearray(headers)
    for index, (name, rva, virtual_size, data, section_flags) in enumerate(sections):
        offset = align(len(output), pe.file_alignment)
        raw_size = align(len(data), pe.file_alignment) if data else 0
        output.extend(bytes(offset - len(output)))
        output.extend(data)
        output.extend(bytes(raw_size - len(data)))
        struct.pack_into(
            "<8sIIIIIIHHI",
            output,
            table + index * 40,
            name.encode("ascii", errors="replace")[:8].ljust(8, b"\0"),
            virtual_size,
            rva,
            raw_size,
            offset if raw_size else 0,
            0,
            0,
            0,
            0,
            section_flags,
        )
    code_size = sum(
        align(len(section[3]), pe.file_alignment)
        for section in sections
        if section[4] & 0x20
    )
    data_size = sum(
        align(len(section[3]), pe.file_alignment)
        for section in sections
        if section[4] & 0x40
    )
    bss_size = sum(section[2] for section in sections if section[4] & 0x80)
    struct.pack_into("<III", output, optional + 4, code_size, data_size, bss_size)
    struct.pack_into("<I", output, optional + 64, checksum(bytes(output)))
    PEImage.parse(output)
    return bytes(output)
