from __future__ import annotations

from dataclasses import replace
import json

import pytest

from exerepair.adapters import enigma_search
from exerepair.adapters.static_recovery import recover_static_payloads
from exerepair.application import recovery
from exerepair.application.recovery import RepairService
from exerepair.application.repair_profiles import repair_profile_document
from exerepair.domain.recovery import PayloadSpec, RecoveryError, RepairProfile
from exerepair.formats.enigma_common import crc32
from exerepair.workflows.repair import BuiltRepair, sha256
from tests.test_enigma_recovery import _configured_pe_fixture


def static_fixture():
    original, _pe, payload = _configured_pe_fixture(salt=7)
    spec = PayloadSpec(0x1000, 0x400, len(payload), 8, crc32(payload), sha256(payload))
    profile = RepairProfile(
        "static-synthetic", sha256(original), len(original), "0" * 64, 0, 0, 1, (spec,),
        static_metadata_rva=0x2040,
    )
    return original, profile, payload


def test_static_repair_recovers_without_runtime_capture_then_reuses_checked_cache(tmp_path, monkeypatch):
    original, profile, clear = static_fixture()
    # An external plan uses the same static path as a built-in exact identity.
    profile = replace(profile, ksa_index=0, prga_index=1, vm_table_count=4,
                      predicate_index=0, true_index=1, dialog_index=None, dialog_destination=None)
    plan = tmp_path / "profile.json"
    plan.write_text(json.dumps(repair_profile_document(profile)), encoding="utf-8")
    source = tmp_path / "input.exe"
    source.write_bytes(original)
    modified = original + b"BUILT"

    def build(data, selected, payloads, _compressor):
        assert data == original
        assert selected.static_metadata_rva == profile.static_metadata_rva
        assert tuple(payload.data for payload in payloads) == (clear,)
        return BuiltRepair(modified, {"modified_sha256": sha256(modified)}, {})

    monkeypatch.setattr(recovery, "build_repair", build)
    service = RepairService(compressor=bytes)
    options = dict(repair_profile=plan, work_dir=tmp_path / "cache",
                   backend="cpu", search_start=7, search_count=1)
    result = service.repair(source, tmp_path / "first.exe", **options)
    assert result.recovered_payload_count == 1
    assert result.output_path.read_bytes() == modified
    assert source.read_bytes() == original
    manifest = json.loads(result.verification_path.read_text())["recovered_manifest"]
    assert manifest
    monkeypatch.setattr(enigma_search, "search_salt", lambda *a, **k: pytest.fail("repeated recovery"))
    assert service.repair(source, tmp_path / "second.exe", **options).output_path.read_bytes() == modified
    (tmp_path / "cache" / "payload-00.bin").write_bytes(b"corrupt")
    with pytest.raises(RecoveryError, match="大小不匹配"):
        service.repair(source, tmp_path / "third.exe", **options)
    assert not (tmp_path / "third.exe").exists()


@pytest.mark.parametrize("damage", ["source", "descriptor", "payload-hash"])
def test_static_recovery_rejects_unbound_or_incorrect_plan(damage):
    original, profile, _clear = static_fixture()
    if damage == "source":
        original += b"changed"
    elif damage == "descriptor":
        profile = replace(profile, payloads=(replace(profile.payloads[0], flags=0),))
    else:
        profile = replace(profile, payloads=(replace(profile.payloads[0], clear_sha256="0" * 64),))
    with pytest.raises(RecoveryError):
        recover_static_payloads(original, profile, backend="cpu", start=7, count=1, progress=lambda _: None)
