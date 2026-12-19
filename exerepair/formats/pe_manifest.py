"""Windows manifest code pages, independent of executable names and engines.

Resource directories are rebuilt; existing non-manifest payloads keep their
original RVAs. The caller appends the result without changing original sections.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
import struct
import xml.etree.ElementTree as ET

from .enigma import EnigmaFormatError, PEImage


_ASSEMBLY = "urn:schemas-microsoft-com:asm.v1"
_APPLICATION = "urn:schemas-microsoft-com:asm.v3"
_WINDOWS_SETTINGS = "http://schemas.microsoft.com/SMI/2019/WindowsSettings"


def validate_active_code_page(locale: str) -> None:
    """Validate documented manifest forms; Windows resolves installed locales."""
    if not isinstance(locale, str) or not (
        locale in ("UTF-8", "Legacy")
        or re.fullmatch(r"[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})+", locale)
    ):
        raise EnigmaFormatError("activeCodePage requires a locale such as ja-JP, UTF-8, or Legacy")


def active_code_page_minimum_os(locale: str) -> str:
    validate_active_code_page(locale)
    return "Windows 10 1903" if locale == "UTF-8" else "Windows 11"


@dataclass
class _ResourceData:
    rva: int
    size: int
    code_page: int
    reserved: int
    replacement: bytes | None = None


@dataclass
class _ResourceDirectory:
    metadata: bytes
    entries: list[tuple[int | str, _ResourceDirectory | _ResourceData]]


def _code_page_manifest(data: bytes | None, locale: str) -> bytes:
    if data is None:
        root = ET.Element(f"{{{_ASSEMBLY}}}assembly", manifestVersion="1.0")
    else:
        try:
            parser = ET.XMLParser(target=ET.TreeBuilder(insert_comments=True, insert_pis=True))
            root = ET.fromstring(data, parser=parser)
        except ET.ParseError as error:
            raise EnigmaFormatError("invalid application manifest XML") from error
        if root.tag != f"{{{_ASSEMBLY}}}assembly":
            raise EnigmaFormatError("unexpected application manifest root")

    def child(parent: ET.Element, tag: str) -> ET.Element:
        matches = parent.findall(tag)
        if len(matches) > 1:
            raise EnigmaFormatError("duplicate activeCodePage manifest settings")
        return matches[0] if matches else ET.SubElement(parent, tag)

    application = child(root, f"{{{_APPLICATION}}}application")
    settings = child(application, f"{{{_APPLICATION}}}windowsSettings")
    child(settings, f"{{{_WINDOWS_SETTINGS}}}activeCodePage").text = locale
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def resource_directory_offset(data: bytes, pe: PEImage) -> int:
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    optional = nt + 24
    directories = optional + (96 if pe.bitness == 32 else 112)
    optional_end = optional + struct.unpack_from("<H", data, nt + 20)[0]
    if directories + 24 > optional_end:
        raise EnigmaFormatError("PE optional header has no room for a resource directory")
    return directories + 16


def active_code_page_resources(data: bytes, target_rva: int, locale: str) -> bytes:
    """Rebuild all resources with an updated or new process manifest.

    Handles PE32/PE32+, named resources, multiple manifest languages and EXEs
    with no resources. Only process manifest ID 1 is updated; other IDs remain.
    Locale names and Legacy require Windows 11; UTF-8 requires Windows 10 1903.
    """
    validate_active_code_page(locale)
    if type(target_rva) is not int or not 0 <= target_rva <= 0xFFFFFFFF:
        raise EnigmaFormatError("resource destination RVA is outside PE range")
    pe = PEImage.parse(data)
    directory_offset = resource_directory_offset(data, pe)
    if struct.unpack_from("<I", data, directory_offset - 20)[0] < 3:
        resource_rva, resource_size = 0, 0
    else:
        resource_rva, resource_size = struct.unpack_from("<II", data, directory_offset)
    if bool(resource_rva) != bool(resource_size):
        raise EnigmaFormatError("incomplete PE resource data directory")

    def read_rva(rva: int, size: int) -> bytes:
        if rva < pe.size_of_headers:
            offset, end = rva, pe.size_of_headers
        else:
            section = pe.section_for_rva(rva)
            offset = pe.rva_to_offset(rva)
            end = section.raw_offset + section.raw_size
        if size <= 0 or offset + size > min(end, len(data)):
            raise EnigmaFormatError("resource payload exceeds file-backed PE range")
        return data[offset:offset + size]

    parsed: dict[int, tuple[int, _ResourceDirectory]] = {}

    def bounded(offset: int, size: int) -> bytes:
        if not 0 <= offset <= resource_size - size:
            raise EnigmaFormatError("resource directory record is out of bounds")
        # The directory's declared range can include virtual resource payloads.
        # Only records and the manifest we edit need bytes in the input file.
        return read_rva(resource_rva + offset, size) if size else b""

    def directory(offset: int, depth: int) -> _ResourceDirectory:
        if offset in parsed:
            prior_depth, result = parsed[offset]
            if prior_depth != depth:
                raise EnigmaFormatError("resource directory has a cyclic or invalid hierarchy")
            return result
        header = bounded(offset, 16)
        named, numeric = struct.unpack_from("<HH", header, 12)
        records = bounded(offset + 16, (named + numeric) * 8)
        result = _ResourceDirectory(header[:12], [])
        parsed[offset] = depth, result
        names = set()
        for index, (name, entry) in enumerate(struct.iter_unpack("<II", records)):
            if bool(name & 0x80000000) != (index < named):
                raise EnigmaFormatError("invalid named resource entry order")
            if name & 0x80000000:
                name_offset = name & 0x7FFFFFFF
                length = struct.unpack("<H", bounded(name_offset, 2))[0]
                try:
                    name = bounded(name_offset + 2, length * 2).decode("utf-16le")
                except UnicodeError as error:
                    raise EnigmaFormatError("invalid UTF-16 resource name") from error
            if name in names:
                raise EnigmaFormatError("duplicate resource name or identifier")
            names.add(name)
            if bool(entry & 0x80000000) != (depth < 2):
                raise EnigmaFormatError("invalid resource directory hierarchy")
            if depth < 2:
                value = directory(entry & 0x7FFFFFFF, depth + 1)
            else:
                value = _ResourceData(*struct.unpack("<IIII", bounded(entry, 16)))
                if value.size:
                    if value.rva < pe.size_of_headers:
                        end = pe.size_of_headers
                    else:
                        section = pe.section_for_rva(value.rva)
                        end = section.virtual_address + max(section.virtual_size, section.raw_size)
                    if value.rva + value.size > min(end, pe.size_of_image):
                        raise EnigmaFormatError("resource payload exceeds mapped PE range")
            result.entries.append((name, value))
        return result

    root = directory(0, 0) if resource_size else _ResourceDirectory(bytes(12), [])
    manifest = next((value for name, value in root.entries if name == 24), None)
    if manifest is None:
        manifest = _ResourceDirectory(bytes(12), [])
    # Windows uses resource ID 1 as an EXE's process manifest. Other IDs can
    # describe components with independent settings and retain their payloads.
    manifest_entries = list(manifest.entries)
    if not any(name == 1 for name, _value in manifest_entries):
        xml = _code_page_manifest(None, locale)
        manifest_entries.append((1, _ResourceDirectory(bytes(12), [
            (0, _ResourceData(0, len(xml), 65001, 0, xml)),
        ])))
    updated = []
    for name, languages in manifest_entries:
        if name != 1:
            updated.append((name, languages))
            continue
        if not languages.entries:
            raise EnigmaFormatError("manifest resource has no language data")
        entries = []
        for language, leaf in languages.entries:
            xml = (leaf.replacement if leaf.replacement is not None else
                   _code_page_manifest(read_rva(leaf.rva, leaf.size), locale))
            entries.append((language, _ResourceData(0, len(xml), 65001, leaf.reserved, xml)))
        updated.append((name, _ResourceDirectory(languages.metadata, entries)))
    root.entries = [(name, value) for name, value in root.entries if name != 24]
    root.entries.append((24, _ResourceDirectory(manifest.metadata, updated)))
    blob = bytearray()
    emitted: dict[int, int] = {}

    def allocate(contents: bytes, alignment: int = 4) -> int:
        blob.extend(bytes(-len(blob) % alignment))
        offset = len(blob)
        if target_rva + offset + len(contents) > 0x100000000 or offset > 0x7FFFFFFF:
            raise EnigmaFormatError("relocated resources exceed PE address range")
        blob.extend(contents)
        return offset

    def emit(node: _ResourceDirectory | _ResourceData) -> int:
        if id(node) in emitted:
            return emitted[id(node)]
        if isinstance(node, _ResourceData):
            rva = node.rva
            if node.replacement is not None:
                rva = target_rva + allocate(node.replacement)
            offset = allocate(struct.pack("<IIII", rva, node.size, node.code_page, node.reserved))
        else:
            named = [(name, value) for name, value in node.entries if isinstance(name, str)]
            numeric = sorted((name, value) for name, value in node.entries if isinstance(name, int))
            if len(named) > 0xFFFF or len(numeric) > 0xFFFF:
                raise EnigmaFormatError("too many resource directory entries")
            ordered = named + numeric
            offset = allocate(node.metadata + struct.pack("<HH", len(named), len(numeric)) + bytes(len(ordered) * 8))
            emitted[id(node)] = offset
            for index, (name, value) in enumerate(ordered):
                if isinstance(name, str):
                    encoded = name.encode("utf-16le")
                    name = allocate(struct.pack("<H", len(encoded) // 2) + encoded, 2) | 0x80000000
                destination = emit(value)
                if isinstance(value, _ResourceDirectory):
                    destination |= 0x80000000
                struct.pack_into("<II", blob, offset + 16 + index * 8, name, destination)
        emitted[id(node)] = offset
        return offset

    emit(root)
    return bytes(blob)
