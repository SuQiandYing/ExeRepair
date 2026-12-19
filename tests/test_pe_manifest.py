import struct
import xml.etree.ElementTree as ET

import pytest

from exerepair.formats.enigma import EnigmaFormatError, PEImage
from exerepair.formats.pe_manifest import active_code_page_resources, resource_directory_offset
from tests.helpers import make_pe


MANIFEST = b'''<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
<dependency><dependentAssembly><assemblyIdentity name="Microsoft.Windows.Common-Controls"
 type="win32" version="6.0.0.0" processorArchitecture="x86"
 publicKeyToken="6595b64144ccf1df" language="*"/></dependentAssembly></dependency>
<trustInfo xmlns="urn:schemas-microsoft-com:asm.v2"><security><requestedPrivileges>
<requestedExecutionLevel level="asInvoker" uiAccess="false"/>
</requestedPrivileges></security></trustInfo>
<application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings>
<dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true</dpiAware>
<activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>
</windowsSettings></application></assembly>'''


def resource_image(bitness=32):
    data = make_pe(bitness, raw_size=0x1000)
    optional = 0x98
    directory_offset = optional + (96 if bitness == 32 else 112)
    struct.pack_into("<I", data, directory_offset-4, 16)
    struct.pack_into("<II", data, directory_offset+16, 0x1000, 0x1000)
    struct.pack_into("<II", data, optional+0x38, 0x2000, 0x200)
    struct.pack_into("<II", data, optional+0x20, 0x1000, 0x200)

    def directory(offset, entries):
        struct.pack_into("<IIHHHH", data, 0x200+offset, 0, 12345, 1, 2, 0, len(entries))
        for index, (name, destination) in enumerate(entries):
            struct.pack_into("<II", data, 0x210+offset+index*8, name, destination)

    directory(0, [(10, 0x80000020), (24, 0x80000050)])
    directory(0x20, [(1, 0x80000038)])
    directory(0x38, [(1033, 0xB0)])
    directory(0x50, [(1, 0x80000068)])
    directory(0x68, [(1033, 0x90), (1041, 0xA0)])
    for leaf, payload in [(0x90, 0x200), (0xA0, 0x600)]:
        struct.pack_into("<IIII", data, 0x200+leaf, 0x1000+payload, len(MANIFEST), 65001, 0)
        data[0x200+payload:0x200+payload+len(MANIFEST)] = MANIFEST
    struct.pack_into("<IIII", data, 0x2B0, 0x1F00, 4, 0, 0)
    data[0x1100:0x1104] = b"keep"
    return bytes(data)


def resource_records(blob):
    """Read the public PE resource hierarchy, independent of emitted offsets."""
    records = {}

    def visit(offset, path):
        named, numeric = struct.unpack_from("<HH", blob, offset + 12)
        for index in range(named + numeric):
            name, entry = struct.unpack_from("<II", blob, offset + 16 + index * 8)
            if name & 0x80000000:
                start = name & 0x7FFFFFFF
                length = struct.unpack_from("<H", blob, start)[0]
                name = blob[start + 2:start + 2 + length * 2].decode("utf-16le")
            if entry & 0x80000000:
                visit(entry & 0x7FFFFFFF, (*path, name))
            else:
                records[(*path, name)] = struct.unpack_from("<IIII", blob, entry)

    visit(0, ())
    return records


def pe_resources(data):
    pe = PEImage.parse(data)
    rva, size = struct.unpack_from("<II", data, resource_directory_offset(data, pe))
    offset = pe.rva_to_offset(rva)
    return resource_records(data[offset:offset + size])


@pytest.mark.parametrize("bitness", [32, 64])
@pytest.mark.parametrize("locale", ["ja-JP", "zh-CN", "zh-TW", "ko-KR", "UTF-8", "Legacy"])
def test_manifest_changes_codepage_and_preserves_other_resource_addresses(bitness, locale):
    original = resource_image(bitness)
    result = active_code_page_resources(original, 0x8000, locale)
    # Existing opaque resource data remains at its original RVA.
    records = resource_records(result)
    assert records[10, 1, 1033] == (0x1F00, 4, 0, 0)
    for language in (1033, 1041):
        rva, size, encoding, reserved = records[24, 1, language]
        assert (encoding, reserved) == (65001, 0)
        root = ET.fromstring(result[rva-0x8000:rva-0x8000+size])
        assert root.find(".//{http://schemas.microsoft.com/SMI/2019/WindowsSettings}activeCodePage").text == locale
        assert root.find(".//{urn:schemas-microsoft-com:asm.v2}requestedExecutionLevel").get("level") == "asInvoker"
        assert root.find(".//{http://schemas.microsoft.com/SMI/2005/WindowsSettings}dpiAware").text == "true"
        assert root.find(".//{urn:schemas-microsoft-com:asm.v1}assemblyIdentity").get("name") == "Microsoft.Windows.Common-Controls"


@pytest.mark.parametrize("damage", [
    "directory", "leaf", "payload", "xml", "empty_xml", "cycle",
    "virtual_directory", "virtual_manifest",
])
def test_manifest_rejects_corrupted_resources(damage):
    data = bytearray(resource_image())
    if damage == "directory":
        struct.pack_into("<I", data, 0x21C, 0x80000FF8)
    elif damage == "leaf":
        struct.pack_into("<I", data, 0x27C, 0xFFC)
    elif damage == "payload":
        struct.pack_into("<I", data, 0x290, 0x5000)
    elif damage == "xml":
        data[0x400] = ord("!")
    elif damage == "empty_xml":
        struct.pack_into("<I", data, 0x294, 0)
    elif damage == "cycle":
        struct.pack_into("<I", data, 0x21C, 0x80000000)
    elif damage in ("virtual_directory", "virtual_manifest"):
        struct.pack_into("<I", data, 0x178 + 8, 0x3000)
        struct.pack_into("<I", data, 0x98 + 56, 0x4000)
        struct.pack_into("<I", data, 0x98 + 96 + 20, 0x2800)
        if damage == "virtual_directory":
            struct.pack_into("<I", data, 0x21C, 0x80002000)
        else:
            struct.pack_into("<I", data, 0x290, 0x3000)
    with pytest.raises(EnigmaFormatError):
        active_code_page_resources(bytes(data), 0x8000, "ja-JP")


def test_manifest_preserves_named_resources_and_component_manifests():
    data = bytearray(resource_image())
    # A named resource type precedes numeric RT_MANIFEST. Component ID 2 must
    # retain its independent manifest when the missing process ID 1 is added.
    struct.pack_into("<HH", data, 0x20C, 1, 1)
    struct.pack_into("<I", data, 0x210, 0x800000D0)
    encoded = "CUSTOM_日本語".encode("utf-16le")
    struct.pack_into("<H", data, 0x2D0, len(encoded) // 2)
    data[0x2D2:0x2D2 + len(encoded)] = encoded
    struct.pack_into("<I", data, 0x260, 2)
    result = active_code_page_resources(bytes(data), 0x8000, "ja-JP")
    records = resource_records(result)
    assert records["CUSTOM_日本語", 1, 1033] == (0x1F00, 4, 0, 0)
    for language, entry in ((1033, 0x290), (1041, 0x2A0)):
        assert records[24, 2, language] == struct.unpack_from("<IIII", data, entry)
    rva, size, _encoding, _reserved = records[24, 1, 0]
    manifest = ET.fromstring(result[rva - 0x8000:rva - 0x8000 + size])
    assert manifest.find(".//{http://schemas.microsoft.com/SMI/2019/WindowsSettings}activeCodePage").text == "ja-JP"


@pytest.mark.parametrize("locale", [None, "ja-JP", "zh-CN"])
def test_startup_builder_uses_explicit_codepage_and_preserves_original_sections(locale):
    from exerepair.domain.recovery import DiscCheckProfile, StartupRegistryProfile
    from exerepair.workflows.disc_repair import build_disc_repair
    from exerepair.workflows.repair import apply_binary_patch, sha256

    original = bytearray(resource_image())
    struct.pack_into("<I", original, 0x98+0x1C, 0x400000)
    struct.pack_into("<I", original, 0x98+0x10, 0x1000)
    original = bytes(original)
    profile = DiscCheckProfile(
        name="startup-installation", baseline_sha256=sha256(original),
        baseline_size=len(original), image_base=0x400000, entry_rva=0x1000,
        entry_bytes=original[0x200:0x206], module_image_size=0x2000,
        caller_return_rva=0, caller_guard=b"", return_rva=0, return_guard=b"",
        success_flag_rva=0, region_patch_sites=((0x1000, b"\x75\x01", b"\xeb\x01"),),
        active_code_page=locale,
        startup_registry=StartupRegistryProfile(
            wide=True, image_size=0x2000,
            open_calls=((0x1106, bytes.fromhex("ff1500104000")),),
            query_calls=((0x1206, bytes.fromhex("ff1504104000")),),
            directory_values=("exe_dir", "dat_dir"), setup_values=("dat_setup",),
        ),
    )
    built = build_disc_repair(original, profile)
    assert apply_binary_patch(original, built.patch) == built.data
    assert built.data[0x200:len(original)] == original[0x200:]
    pe = PEImage.parse(built.data)
    rva, length, _codepage, _reserved = pe_resources(built.data)[24, 1, 1033]
    manifest = ET.fromstring(built.data[pe.rva_to_offset(rva):pe.rva_to_offset(rva)+length])
    assert manifest.find(".//{http://schemas.microsoft.com/SMI/2019/WindowsSettings}activeCodePage").text == (locale or "UTF-8")
    if locale is not None:
        assert built.report["helper_layout"]["active_code_page_minimum_os"] == "Windows 11"
    else:
        assert "active_code_page" not in built.report["helper_layout"]
    assert built.report["runtime_launch_verified"] is False
