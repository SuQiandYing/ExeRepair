"""Load explicit, bounded configurations for the guarded disc-check builder."""
from __future__ import annotations

from pathlib import Path

from ..domain.recovery import DiscCheckProfile, RecoveryError
from ..workflows.disc_repair import validate_disc_profile
from .profile_json import fields, hex_bytes, read_profile_document, sha256_field, uint32


_INTEGER_FIELDS = (
    "baseline_size", "image_base", "entry_rva", "module_image_size",
    "caller_return_rva", "return_rva", "success_flag_rva",
)
_BYTE_FIELDS = ("entry_bytes", "caller_guard", "return_guard")
_REQUIRED = frozenset(("format", "name", "baseline_sha256", *_INTEGER_FIELDS, *_BYTE_FIELDS))
_OPTIONAL = frozenset(("allow_dynamic_base_without_relocations", "runtime_note"))


def load_disc_profile(path: str | Path) -> DiscCheckProfile:
    """Load a scalar disc-check configuration without registering it globally."""
    data = read_profile_document(path, "外部光盘配置", 65536)
    fields(data, _REQUIRED, _OPTIONAL, "外部光盘配置")
    if data["format"] != "exerepair.disc-profile.v1":
        raise RecoveryError("不支持的外部光盘配置格式")
    name = data["name"]
    digest = sha256_field("baseline_sha256", data["baseline_sha256"], "外部光盘配置")
    note = data.get("runtime_note", "")
    dynamic = data.get("allow_dynamic_base_without_relocations", False)
    if not isinstance(name, str) or not name.strip() or len(name) > 128:
        raise RecoveryError("外部光盘配置名称无效")
    if not isinstance(note, str) or len(note) > 2048:
        raise RecoveryError("外部光盘配置运行提示无效")
    if type(dynamic) is not bool:
        raise RecoveryError("外部光盘配置动态基址选项必须是布尔值")
    integers = {field: uint32(field, data[field], "外部光盘配置") for field in _INTEGER_FIELDS}
    if integers["baseline_size"] == 0:
        raise RecoveryError("外部光盘配置输入长度必须大于零")
    encoded = {field: hex_bytes(field, data[field], "外部光盘配置") for field in _BYTE_FIELDS}
    profile = DiscCheckProfile(
        name=name,
        baseline_sha256=digest.lower(),
        **integers,
        **encoded,
        allow_dynamic_base_without_relocations=dynamic,
        runtime_note=note,
    )
    validate_disc_profile(profile)
    return profile
