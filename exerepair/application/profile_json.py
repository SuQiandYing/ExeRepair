"""Bounded JSON primitives shared by explicit repair configurations."""
from __future__ import annotations

import json
from pathlib import Path
import re

from ..domain.recovery import RecoveryError


_HEX = re.compile(r"[0-9a-fA-F]+\Z")
_HEX_NUMBER = re.compile(r"0[xX][0-9a-fA-F]+\Z")


def read_profile_document(path: str | Path, label: str, limit: int) -> dict:
    def unique(pairs):
        result = {}
        for name, value in pairs:
            if name in result:
                raise RecoveryError(f"{label}包含重复字段：{name}")
            result[name] = value
        return result

    source = Path(path).expanduser().resolve(strict=True)
    with source.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise RecoveryError(f"{label}超过大小限制")
    try:
        data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
    except RecoveryError:
        raise
    except (UnicodeError, ValueError, RecursionError) as error:
        raise RecoveryError(f"{label}不是有效的 UTF-8 JSON") from error
    if not isinstance(data, dict):
        raise RecoveryError(f"{label}根节点必须是对象")
    return data


def uint32(name: str, value: object, label: str) -> int:
    if type(value) is int:
        result = value
    elif isinstance(value, str) and _HEX_NUMBER.fullmatch(value):
        result = int(value, 16)
    else:
        raise RecoveryError(f"{label}字段必须为整数或十六进制字符串：{name}")
    if not 0 <= result <= 0xFFFFFFFF:
        raise RecoveryError(f"{label}整数超出 32 位范围：{name}")
    return result


def hex_bytes(name: str, value: object, label: str, *, maximum: int = 256) -> bytes:
    if (not isinstance(value, str) or not 2 <= len(value) <= maximum * 2
            or len(value) % 2 or not _HEX.fullmatch(value)):
        raise RecoveryError(f"{label}字段必须为非空十六进制字节：{name}")
    return bytes.fromhex(value)


def sha256_field(name: str, value: object, label: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or not _HEX.fullmatch(value):
        raise RecoveryError(f"{label} SHA-256 无效：{name}")
    return value.lower()


def fields(data: object, required: set | frozenset, optional: set | frozenset, label: str) -> dict:
    if not isinstance(data, dict):
        raise RecoveryError(f"{label}必须是对象")
    missing = required - data.keys()
    unknown = data.keys() - required - optional
    if missing or unknown:
        raise RecoveryError(f"{label}字段不匹配：缺少 {sorted(missing)}；未知 {sorted(unknown)}")
    return data
