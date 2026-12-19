"""Offline discovery of the PE32 Enigma register-ABI payload family.

The native routines and VM operand shapes identify a supported ABI. Addresses,
table order, metadata, payloads and input identity come from the current image.
An empty payload tuple means that plaintext hashes still need recovery.
"""
from __future__ import annotations

import hashlib
import re
import struct

from ..domain.recovery import PayloadSpec, RecoveryError, RepairProfile, WindowsRuntimeCompat
from ..formats.enigma import (
    EnigmaFormatError, PEImage, bcj_transform, decode_enigma_bootstrap, extract_enigma_engine,
)
from ..formats.enigma_loader import loader_layout, runtime_records
from ..formats.enigma_unpack import parse_configuration, stored_sections
from .native_discovery import _locate_engine_base
from .repair import TRUE_RECORD, predicate_record


# Position-independent RC4 implementations, including their register/return ABI.
# These are compiler-routine signatures, not fingerprints of a game or wrapper.
RC4_KSA = bytes.fromhex(
    "5356575581c400ffffff8bf98bca8be884c9765333db8bf4881c1f33c08ac1508bc3"
    "5a518bca99f7f9598a4415008806434681fb0001000075de33c033db8bf48a141f33"
    "c98aca03c133c98a0e03c125ff0000008a0c07880c1f881407434681fb0001000075"
    "d981c4000100005d5f5e5bc3"
)
RC4_PRGA = bytes.fromhex(
    "558bec81c4f0feffff535657894df48955f88945fc8b7d088b5d0c837df4000f8e"
    "9300000033f68d8df0feffff8bc699f7ff8a04138801464181fe0001000075ec33d2"
    "33c98b45f44885c07c6b408945f033f64280e2ff33c08ac28a8405f0feffff8d0c"
    "0880e1ff33db8ad98a9c1df0feffff8bfa81e7ff000000889c3df0feffff33db8ad9"
    "88841df0feffff33db8ada02841df0feffff24ff8b5dfc8a1c3325ff000000329c05"
    "f0feffff8b45f8881c3046ff4df0759b5f5e5b8be55dc20800"
)


def payload_spec(pe, descriptor, clear_sha256: str) -> PayloadSpec:
    return PayloadSpec(
        descriptor.rva, pe.rva_to_offset(descriptor.rva), descriptor.packed_size,
        descriptor.flags, descriptor.crc32, clear_sha256,
    )


def _unique(values, label):
    if len(values) != 1:
        raise RecoveryError(f"{label}候选数为 {len(values)}；不支持自动载荷修复")
    return values[0]


def _native_calls(engine, records, signature):
    matches = []
    for index, record in enumerate(records):
        fields = struct.unpack("<18I", record)
        if fields[0] == 0x60 and fields[3] == 0x90:
            target = fields[7]
            if engine[target:target + len(signature)] == signature:
                matches.append((index, target))
    return matches


def _copy_abi_matches(records, ksa, prga):
    if ksa < 3 or prga != ksa + 7:
        return False
    # These moves establish the ESI destination and EBX descriptor (+8 size,
    # +16 source RVA). Variable VM return slots are deliberately not guessed.
    expected = (
        (ksa - 3, 0x52, 0x8C, 0x27, 0x8C, 0x2C, 0),
        (ksa - 2, 0x51, 0x8C, 0x26, 0x8D, 0x29, 0x108),
        (ksa - 1, 0x51, 0x8C, 0x25, 0x8D, 0x29, 8),
        (prga - 3, 0x52, 0x8C, 0x25, 0x8C, 0x2B, 0),
        (prga - 2, 0x52, 0x8C, 0x27, 0x8C, 0x25, 0),
        (prga - 1, 0x52, 0x8C, 0x26, 0x8D, 0x28, 8),
    )
    for index, opcode, left_type, left, right_type, right, displacement in expected:
        fields = struct.unpack("<18I", records[index])
        if tuple(fields[n] for n in (0, 3, 4, 8, 9, 12)) != (
            opcode, left_type, left, right_type, right, displacement,
        ):
            return False
    return True


def discover_payload_static(data: bytes) -> RepairProfile:
    """Identify a supported payload plan without running an EXE or searching keys."""
    try:
        pe = PEImage.parse(data)
        if pe.bitness != 32:
            raise RecoveryError("自动载荷复制当前仅支持 PE32")
        bootstrap = decode_enigma_bootstrap(data, pe)
        _, _, encoded = extract_enigma_engine(data, pe, bootstrap)
        engine = bytes(bcj_transform(encoded, encode=False))
        runtime = runtime_records(engine)
        pairs = [
            (ksa, ksa_operand, prga, prga_operand)
            for ksa, ksa_operand in _native_calls(engine, runtime.records, RC4_KSA)
            for prga, prga_operand in _native_calls(engine, runtime.records, RC4_PRGA)
            if _copy_abi_matches(runtime.records, ksa, prga)
        ]
        ksa, ksa_operand, prga, prga_operand = _unique(pairs, "RC4 载荷复制 ABI")
        predicates = []
        for index, record in enumerate(runtime.records):
            operand = struct.unpack_from("<I", record, 48)[0]
            if record == predicate_record(operand):
                predicates.append((index, operand))
        predicate, return_operand = _unique(predicates, "VM 谓词")
        # Identical MOV AL,1 records are interchangeable; sharing them is safe.
        truth = next((i for i, record in enumerate(runtime.records) if record == TRUE_RECORD), None)
        if truth is None:
            raise RecoveryError("VM 中缺少支持的真值记录")
        if runtime.record_offsets.count(runtime.record_offsets[predicate]) != 1:
            raise RecoveryError("谓词记录存在多个 VM 引用")

        # Only immediates in the decoded startup section are considered. The
        # metadata ciphertext and plaintext must both pass their MD5 checks.
        section = pe.section_for_rva(pe.entry_rva)
        region = bootstrap.decoded_image[
            bootstrap.entry_offset:section.raw_offset + section.raw_size
        ]
        candidates = {}
        for match in re.finditer(rb"\x68(.{4})", region, re.DOTALL):
            rva = struct.unpack("<I", match[1])[0]
            if not pe.size_of_headers <= rva < pe.size_of_image:
                continue
            try:
                configuration = parse_configuration(data, pe, rva)
            except EnigmaFormatError:
                continue
            candidates[rva] = configuration
        metadata = _unique(list(candidates), "静态元数据")
        configuration = parse_configuration(
            data, pe, metadata, loader=engine, layout=loader_layout(engine),
        )
        if not any(item.ciphertext for item in stored_sections(data, pe, configuration)):
            raise RecoveryError("静态元数据没有非空载荷")
        engine_base = _locate_engine_base(pe, PEImage.parse(engine))
        return RepairProfile(
            name=f"enigma-{bootstrap.version}-static-payload",
            baseline_sha256=hashlib.sha256(data).hexdigest(), baseline_size=len(data),
            engine_sha256=hashlib.sha256(encoded).hexdigest(),
            engine_base_delta=engine_base,
            vm_table_offset=runtime.header - len(runtime.records) * 4,
            vm_table_count=len(runtime.records), payloads=(),
            dialog_index=None, dialog_destination=None,
            predicate_index=predicate, true_index=truth,
            predicate_record_offset=runtime.record_offsets[predicate],
            true_record_offset=runtime.record_offsets[truth],
            predicate_return_operand=return_operand,
            ksa_index=ksa, prga_index=prga,
            ksa_operand=ksa_operand, prga_operand=prga_operand,
            native_call_target_type=0x90, allow_dynamic_base=True,
            static_metadata_rva=metadata,
            windows_compat=WindowsRuntimeCompat(directory_query=True, dpi_aware=True),
        )
    except (EnigmaFormatError, struct.error) as error:
        raise RecoveryError(f"无法建立静态载荷修复配置：{error}") from error
