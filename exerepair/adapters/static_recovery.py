"""Recover packed payloads directly from identity-bound Enigma metadata."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace

from ..domain.recovery import RecoveredPayload, RecoveryError, RepairProfile
from ..formats.enigma import PEImage
from ..formats.enigma_common import decipher, section_key
from ..formats.enigma_unpack import parse_configuration, stored_sections
from ..workflows.repair import sha256, validate_payloads
from ..workflows.payload_discovery import payload_spec


def recover_static_payloads(
    original: bytes, profile: RepairProfile, *, backend: str, start: int, count: int,
    progress: Callable[[str], None],
) -> tuple[RecoveredPayload, ...]:
    if len(original) != profile.baseline_size or sha256(original) != profile.baseline_sha256:
        raise RecoveryError("静态恢复源身份不匹配")
    if profile.static_metadata_rva is None:
        raise RecoveryError("该配置没有已验证的静态元数据地址")
    pe = PEImage.parse(original)
    configuration = parse_configuration(original, pe, profile.static_metadata_rva)
    sections = stored_sections(original, pe, configuration)
    nonempty = tuple(section for section in sections if section.ciphertext)
    actual = tuple(
        (item.descriptor.rva, pe.rva_to_offset(item.descriptor.rva),
         item.descriptor.packed_size, item.descriptor.flags, item.descriptor.crc32)
        for item in nonempty
    )
    expected = tuple(
        (spec.source_rva, spec.source_offset, spec.size, spec.flags, spec.crc32)
        for spec in profile.payloads
    )
    if profile.payloads and actual != expected:
        raise RecoveryError("静态元数据载荷与已验证配置不匹配")
    from .enigma_search import search_salt

    progress(f"已从静态元数据解析 {len(nonempty)} 个非空载荷；正在校验恢复内容")
    salt = search_salt(
        sections, backend=backend, start=start, count=count,
        progress=lambda checked, total, name: progress(
            f"{name} 已检查 {checked:,}/{total:,} 个候选"
        ),
    )
    recovered = tuple(
        decipher(section.ciphertext, section.descriptor.seed if salt is None
                 else section_key(section.descriptor.seed, salt))
        if section.descriptor.flags & 8 else section.ciphertext
        for section in nonempty
    )
    if not profile.payloads:
        profile = replace(profile, payloads=tuple(
            payload_spec(pe, section.descriptor, sha256(clear))
            for section, clear in zip(nonempty, recovered)
        ))
    payloads = tuple(RecoveredPayload(spec, clear)
                     for spec, clear in zip(profile.payloads, recovered))
    validate_payloads(original, profile, payloads)
    progress(f"已恢复并通过全部 CRC32、解压和 SHA-256 校验：{len(payloads)} 个载荷")
    return payloads
