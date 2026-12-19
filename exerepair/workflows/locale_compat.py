"""Process-code-page compatibility for ordinary PE32/PE32+ executables."""
from __future__ import annotations

import base64
from dataclasses import replace
import struct

from ..domain.recovery import RecoveryError
from ..formats.enigma import EnigmaFormatError, PEImage
from ..formats.pe_manifest import (
    active_code_page_minimum_os, active_code_page_resources, resource_directory_offset,
)
from .repair import BuiltRepair, align, apply_binary_patch, sha256


def build_code_page_compatibility(original: bytes, locale: str) -> BuiltRepair:
    """Append manifest resources, preserving entry point and existing data.

    This path needs no engine profile, Frida, registry emulation or system locale
    changes. The caller selects the locale from the application's data encoding.
    """
    try:
        minimum_os = active_code_page_minimum_os(locale)
        pe = PEImage.parse(original)
    except EnigmaFormatError as error:
        raise RecoveryError(f"无法读取代码页兼容输入：{error}") from error
    nt = struct.unpack_from("<I", original, 0x3C)[0]
    optional = nt + 24
    optional_size = struct.unpack_from("<H", original, nt + 20)[0]
    characteristics = struct.unpack_from("<H", original, nt + 22)[0]
    if not characteristics & 2 or characteristics & 0x2000:
        raise RecoveryError("进程代码页兼容需要 EXE 输入")
    resource_offset = resource_directory_offset(original, pe)
    directories = resource_offset - 16
    directory_count = struct.unpack_from("<I", original, directories - 4)[0]
    if directories + directory_count * 8 > optional + optional_size:
        raise RecoveryError("PE 数据目录超出可选头")
    if directory_count > 4 and any(struct.unpack_from("<II", original, directories + 32)):
        raise RecoveryError("不修改带有数字签名的输入")
    if pe.section_alignment & (pe.section_alignment - 1) or pe.section_alignment < pe.file_alignment:
        raise RecoveryError("PE 节对齐无效")
    slot = optional + optional_size + len(pe.sections) * 40
    last = pe.sections[-1]
    end_rva = max(s.virtual_address + max(s.virtual_size, s.raw_size) for s in pe.sections)
    # Reuse an ordinary data section at EOF without materializing an existing
    # zero-filled tail, moving overlays, or changing its memory permissions.
    extend_last = (
        last.raw_size > 0
        and last.raw_offset + last.raw_size == len(original)
        and last.virtual_size <= last.raw_size
        and last.virtual_address == max(s.virtual_address for s in pe.sections)
        and last.virtual_address + last.raw_size == end_rva
        and last.raw_offset % pe.file_alignment == 0
        and last.raw_size % pe.file_alignment == 0
        and last.characteristics & 0x40000040 == 0x40000040
        and not last.characteristics & 0x320000A0  # executable, shared, discardable, code, BSS
    )
    raw_start = align(len(original), pe.file_alignment)
    if extend_last:
        new_rva = last.virtual_address + raw_start - last.raw_offset
    else:
        if slot + 40 > pe.size_of_headers or original[slot:slot + 40] != bytes(40):
            raise RecoveryError("没有安全的空白 PE 节表槽")
        new_rva = align(max(pe.size_of_image, end_rva), pe.section_alignment)
    try:
        resources = active_code_page_resources(original, new_rva, locale)
    except EnigmaFormatError as error:
        raise RecoveryError(f"无法重建 PE manifest：{error}") from error
    raw_size = align(len(resources), pe.file_alignment)
    image_size = max(pe.size_of_image, align(new_rva + len(resources), pe.section_alignment))
    initialized = struct.unpack_from("<I", original, optional + 8)[0] + raw_size
    if (max(image_size, raw_start + raw_size, initialized) > 0xFFFFFFFF
            or (not extend_last and len(pe.sections) >= 0xFFFF)
            or (pe.bitness == 32 and pe.image_base + image_size > 0x100000000)):
        raise RecoveryError("新增兼容资源超出 PE 地址范围")
    modified = bytearray(original)
    if extend_last:
        section = slot - 40
        virtual_size = new_rva + len(resources) - last.virtual_address
        section_raw_size = raw_start + raw_size - last.raw_offset
        struct.pack_into("<I", modified, section + 8, virtual_size)
        struct.pack_into("<I", modified, section + 16, section_raw_size)
        expected_sections = (*pe.sections[:-1], replace(
            last, virtual_size=virtual_size, raw_size=section_raw_size,
        ))
    else:
        struct.pack_into("<8sIIIIIIHHI", modified, slot, b".compat", len(resources), new_rva,
                         raw_size, raw_start, 0, 0, 0, 0, 0x40000040)
        struct.pack_into("<H", modified, nt + 6, len(pe.sections) + 1)
        expected_sections = None
    struct.pack_into("<I", modified, optional + 8, initialized)
    struct.pack_into("<I", modified, optional + 56, image_size)
    for index in range(directory_count, 3):
        struct.pack_into("<II", modified, directories + index * 8, 0, 0)
    struct.pack_into("<I", modified, directories - 4, max(3, directory_count))
    struct.pack_into("<II", modified, resource_offset, new_rva, len(resources))
    appended = bytes(raw_start - len(original)) + resources + bytes(raw_size - len(resources))
    modified.extend(appended)
    # PE checksum, separate from Authenticode; the checksum field itself is zero.
    struct.pack_into("<I", modified, optional + 64, 0)
    checksum_data = modified if len(modified) % 2 == 0 else modified + b"\0"
    checksum = sum(word[0] for word in struct.iter_unpack("<H", checksum_data))
    while checksum >> 16:
        checksum = (checksum & 0xFFFF) + (checksum >> 16)
    struct.pack_into("<I", modified, optional + 64, (checksum + len(modified)) & 0xFFFFFFFF)
    parsed = PEImage.parse(modified)
    preserved = (parsed.sections == expected_sections if extend_last
                 else parsed.sections[:-1] == pe.sections)
    if parsed.entry_rva != pe.entry_rva or not preserved:
        raise RecoveryError("兼容 PE 重读校验失败")
    if modified[pe.size_of_headers:len(original)] != original[pe.size_of_headers:]:
        raise RecoveryError("原始节或文件尾发生变化")
    edits = []
    start = 0
    while start < pe.size_of_headers:
        if original[start] == modified[start]:
            start += 1
            continue
        end = start + 1
        while end < pe.size_of_headers and original[end] != modified[end]:
            end += 1
        edits.append({"offset": start, "length": end - start,
                      "replacement_base64": base64.b64encode(modified[start:end]).decode("ascii")})
        start = end
    edits.append({"offset": len(original), "length": len(appended), "mode": "append",
                  "replacement_base64": base64.b64encode(appended).decode("ascii")})
    patch = {"format": "seep.binary-patch.v2", "baseline_sha256": sha256(original),
             "modified_sha256": sha256(modified), "length": len(original),
             "modified_length": len(modified), "edits": edits}
    if apply_binary_patch(original, patch) != bytes(modified):
        raise RecoveryError("代码页兼容补丁重放失败")
    return BuiltRepair(bytes(modified), patch, {
        "strategy": "process-code-page", "active_code_page": locale, "minimum_os": minimum_os,
        "resource_layout": "extend-last-section" if extend_last else "append-section",
        "baseline_sha256": patch["baseline_sha256"], "modified_sha256": patch["modified_sha256"],
        "original_entry_rva": hex(pe.entry_rva), "original_packed_sections_unchanged": True,
        "original_overlay_unchanged": True, "patch_replay_verified": True, "new_rwx_sections": False,
        "host_registry_writes": False, "system_locale_changed": False, "runtime_launch_verified": False,
    })
