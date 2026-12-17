"""Explicit, identity-bound payload repair plans without a global registry edit."""
from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

from ..domain.recovery import (
    GuardedEngineEdit,
    PayloadSpec,
    RecoveryError,
    RepairProfile,
    RuntimeCopyABI,
    WindowsRuntimeCompat,
)
from ..workflows.directory_compat import validate_windows_compat
from ..workflows.repair import (
    runtime_copy_abi,
    validate_copy_abi,
    windows_runtime_compat,
)
from .profile_json import fields, hex_bytes, read_profile_document, sha256_field, uint32

_LABEL = "外部载荷修复配置"
_INTEGER_FIELDS = ("baseline_size", "engine_base_delta", "vm_table_offset", "vm_table_count",
                   "ksa_index", "prga_index", "ksa_operand", "prga_operand")
_REQUIRED = frozenset(("format", "name", "baseline_sha256", "engine_sha256", "payloads", "gate",
                       *_INTEGER_FIELDS))
_OPTIONAL = frozenset(("engine_edits", "copy_abi", "windows_compat", "allow_dynamic_base",
                       "native_call_target_type", "static_metadata_rva"))
_PREDICATE = frozenset(("predicate_index", "true_index", "predicate_record_offset",
                        "true_record_offset", "predicate_return_operand"))
_DIALOG = frozenset(("dialog_index", "dialog_destination"))


def _number(name, value):
    return uint32(name, value, _LABEL)


def _boolean(name, value):
    if type(value) is not bool:
        raise RecoveryError(f"{_LABEL}选项必须是布尔值：{name}")
    return value


def _text(name, value, maximum=128):
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise RecoveryError(f"{_LABEL}文本字段无效：{name}")
    return value


def _gate(data, table_count):
    data = fields(data, {"mode"}, _PREDICATE | _DIALOG, f"{_LABEL}.gate")
    mode = data["mode"]
    if mode not in ("explicit", "replace_predicate"):
        raise RecoveryError(f"{_LABEL}未知 gate 模式")
    if mode == "replace_predicate" and not _PREDICATE.issubset(data):
        raise RecoveryError(f"{_LABEL}替换谓词缺少完整 VM 证据")
    if mode == "explicit" and _PREDICATE.intersection(data):
        raise RecoveryError(f"{_LABEL} explicit 模式不能同时指定谓词替换字段")
    result = {name: _number(name, data[name]) for name in _PREDICATE if name in data}
    for name in ("predicate_index", "true_index"):
        if name in result and result[name] >= table_count:
            raise RecoveryError(f"{_LABEL} VM 索引越界：{name}")
    for name in _DIALOG:
        result[name] = None if data.get(name) is None else _number(name, data[name])
        if result[name] is not None and result[name] >= table_count:
            raise RecoveryError(f"{_LABEL} VM 索引越界：{name}")
    if (result["dialog_index"] is None) != (result["dialog_destination"] is None):
        raise RecoveryError(f"{_LABEL}可选注册分支配置不完整")
    result["preserve_predicate"] = mode == "explicit"
    if result["preserve_predicate"]:
        result.update(dict.fromkeys(_PREDICATE, 0))
    return result


def _engine_edits(rows, table_count):
    if not isinstance(rows, list) or len(rows) > 256:
        raise RecoveryError(f"{_LABEL} engine_edits 必须为最多 256 项的数组")
    result = []
    for row in rows:
        row = fields(row, {"anchor", "location", "expected", "replacement", "symbol"},
                     {"displacement"}, f"{_LABEL}.engine_edits")
        expected = hex_bytes("expected", row["expected"], _LABEL, maximum=4096)
        replacement = hex_bytes("replacement", row["replacement"], _LABEL, maximum=4096)
        if len(expected) != len(replacement):
            raise RecoveryError(f"{_LABEL}引擎补丁长度不匹配")
        location = _number("location", row["location"])
        displacement = _number("displacement", row.get("displacement", 0))
        anchor = row["anchor"]
        if anchor not in ("engine", "vm_record", "vm_table"):
            raise RecoveryError(f"{_LABEL}未知引擎补丁定位方式")
        if anchor != "engine" and location >= table_count:
            raise RecoveryError(f"{_LABEL}引擎补丁 VM 索引越界")
        if anchor == "vm_record" and displacement + len(expected) > 72:
            raise RecoveryError(f"{_LABEL}引擎补丁超出 VM 记录")
        if anchor == "vm_table" and (displacement or len(expected) != 4):
            raise RecoveryError(f"{_LABEL} VM 表补丁必须定位单个 DWORD")
        result.append(GuardedEngineEdit(location, expected, replacement,
                                        _text("symbol", row["symbol"], 256), anchor, displacement))
    return tuple(result)


def _copy_abi(data):
    allowed = set(RuntimeCopyABI.__dataclass_fields__)
    data = fields(data, set(), allowed, f"{_LABEL}.copy_abi")
    values = {name: _number(name, value) for name, value in data.items() if name.endswith(("offset", "bytes"))}
    for name in ("descriptor_register", "destination_register"):
        if name in data:
            values[name] = _text(name, data[name], 3).lower()
    abi = RuntimeCopyABI(**values)
    validate_copy_abi(abi)
    return abi


def load_repair_profile(path: str | Path) -> RepairProfile:
    data = read_profile_document(path, _LABEL, 1048576)
    fields(data, _REQUIRED, _OPTIONAL, _LABEL)
    if data["format"] != "exerepair.repair-profile.v1":
        raise RecoveryError("不支持的外部载荷修复配置格式")
    numbers = {name: _number(name, data[name]) for name in _INTEGER_FIELDS}
    if not numbers["baseline_size"] or not 1 <= numbers["vm_table_count"] <= 1048576:
        raise RecoveryError(f"{_LABEL}输入大小或 VM 表长度无效")
    for name in ("ksa_index", "prga_index"):
        if numbers[name] >= numbers["vm_table_count"]:
            raise RecoveryError(f"{_LABEL} VM 原生调用索引越界：{name}")
    if numbers["ksa_index"] == numbers["prga_index"]:
        raise RecoveryError(f"{_LABEL} KSA 和 PRGA 调用必须不同")
    rows = data["payloads"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= 64:
        raise RecoveryError(f"{_LABEL} payloads 必须为 1～64 项的数组")
    payloads = []
    for row in rows:
        fields(row, set(PayloadSpec.__dataclass_fields__), set(), f"{_LABEL}.payloads")
        values = {name: _number(name, value) for name, value in row.items() if name != "clear_sha256"}
        values["clear_sha256"] = sha256_field("clear_sha256", row["clear_sha256"], _LABEL)
        spec = PayloadSpec(**values)
        if not spec.source_rva or not spec.size or spec.source_offset + spec.size > numbers["baseline_size"]:
            raise RecoveryError(f"{_LABEL}载荷源范围无效")
        payloads.append(spec)
    if len({p.source_rva for p in payloads}) != len(payloads):
        raise RecoveryError(f"{_LABEL}载荷 source RVA 重复")
    gate = _gate(data["gate"], numbers["vm_table_count"])
    edits = _engine_edits(data.get("engine_edits", []), numbers["vm_table_count"])
    if gate["preserve_predicate"] and not edits:
        raise RecoveryError(f"{_LABEL} explicit 模式需要明确引擎补丁")
    windows = None
    if data.get("windows_compat") is not None:
        value = fields(data["windows_compat"], set(), {"directory_query", "temp_subdirectory", "dpi_aware"},
                       f"{_LABEL}.windows_compat")
        windows = WindowsRuntimeCompat(_boolean("directory_query", value.get("directory_query", False)),
                                       value.get("temp_subdirectory"),
                                       _boolean("dpi_aware", value.get("dpi_aware", False)))
        validate_windows_compat(windows)
    target_type = data.get("native_call_target_type")
    metadata_rva = data.get("static_metadata_rva")
    return RepairProfile(
        name=_text("name", data["name"]),
        baseline_sha256=sha256_field("baseline_sha256", data["baseline_sha256"], _LABEL),
        engine_sha256=sha256_field("engine_sha256", data["engine_sha256"], _LABEL),
        **numbers, **gate, payloads=tuple(payloads), engine_edits=edits,
        native_call_target_type=None if target_type is None else _number("native_call_target_type", target_type),
        allow_dynamic_base=_boolean("allow_dynamic_base", data.get("allow_dynamic_base", False)),
        copy_abi=_copy_abi(data.get("copy_abi", {})), windows_compat=windows,
        static_metadata_rva=None if metadata_rva is None else _number("static_metadata_rva", metadata_rva),
    )


def repair_profile_document(profile: RepairProfile) -> dict:
    """Export confirmed data; no runtime observation or payload bytes are included."""
    gate = {"mode": "explicit" if profile.preserve_predicate else "replace_predicate",
            "dialog_index": profile.dialog_index, "dialog_destination": profile.dialog_destination}
    if not profile.preserve_predicate:
        gate.update({name: getattr(profile, name) for name in _PREDICATE})
    edits = []
    for spec in profile.engine_edits:
        if not isinstance(spec, GuardedEngineEdit):
            offset, expected, replacement, symbol = spec
            spec = GuardedEngineEdit(offset, expected, replacement, symbol)
        edits.append({"anchor": spec.anchor, "location": hex(spec.location),
                      "displacement": spec.displacement, "expected": spec.expected.hex(),
                      "replacement": spec.replacement.hex(), "symbol": spec.symbol})
    windows = windows_runtime_compat(profile)
    return {"format": "exerepair.repair-profile.v1", "name": profile.name,
            "baseline_sha256": profile.baseline_sha256, "engine_sha256": profile.engine_sha256,
            **{name: getattr(profile, name) for name in _INTEGER_FIELDS},
            "payloads": [asdict(spec) for spec in profile.payloads], "gate": gate, "engine_edits": edits,
            "native_call_target_type": profile.native_call_target_type,
            "allow_dynamic_base": profile.allow_dynamic_base,
            "copy_abi": asdict(runtime_copy_abi(profile)),
            "static_metadata_rva": profile.static_metadata_rva,
            "windows_compat": asdict(windows) if windows is not None else None}
