from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from exerepair import cli
from exerepair.application import recovery
from exerepair.application.recovery import RepairService, save_payload_manifest
from exerepair.application.repair_profiles import repair_profile_document
from exerepair.domain.recovery import RecoveryError
from exerepair.ui.viewmodel import ConsoleController, WorkflowKind
from tests.test_enigma_recovery import literal_stream
from tests.test_repair_profiles import payload_repair_fixture


def adjacent_fixture(directory: Path, *, image_base=0x500000):
    original, profile, payloads = payload_repair_fixture(image_base)
    source = directory / "任意名字.exe"
    source.write_bytes(original)
    cache = source.parent / ".exerepair" / profile.baseline_sha256[:12]
    manifest = save_payload_manifest(cache, original, profile, payloads)
    config = cache / "repair-profile.json"
    config.write_text(json.dumps(repair_profile_document(profile)), encoding="utf-8")
    return source, config, manifest, original, profile


@pytest.mark.parametrize("image_base", [0x500000, 0x600000])
def test_adjacent_plan_precedes_structural_guess_and_reuses_source_cache(tmp_path, monkeypatch, image_base):
    source, config, manifest, original, profile = adjacent_fixture(tmp_path, image_base=image_base)
    monkeypatch.setattr(recovery, "identify_profile", lambda _: pytest.fail("structural fallback"))
    service = RepairService(compressor=literal_stream)
    inspection = service.inspect(source)
    assert inspection.profile.baseline_sha256 == profile.baseline_sha256
    assert inspection.repair_profile_path == config
    result = service.repair(source, tmp_path / "elsewhere" / "result.exe")
    report = json.loads(result.verification_path.read_text())
    assert report["external_profile"] == str(config)
    assert report["recovered_manifest"] == str(manifest)
    assert source.read_bytes() == original


def test_adjacent_plan_follows_content_when_executable_is_renamed(tmp_path):
    source, config, _, _, profile = adjacent_fixture(tmp_path)
    renamed = source.with_name("different-name.exe")
    source.rename(renamed)
    inspection = RepairService().inspect(renamed)
    assert inspection.repair_profile_path == config
    assert inspection.profile.baseline_sha256 == profile.baseline_sha256


def test_adjacent_plan_rejects_wrong_full_identity_without_fallback(tmp_path, monkeypatch):
    source, config, _, _, profile = adjacent_fixture(tmp_path)
    wrong = replace(profile, baseline_sha256=profile.baseline_sha256[:12] + "0" * 52)
    config.write_text(json.dumps(repair_profile_document(wrong)), encoding="utf-8")
    monkeypatch.setattr(recovery, "identify_profile", lambda _: pytest.fail("unsafe fallback"))
    with pytest.raises(RecoveryError, match="SHA-256"):
        RepairService().inspect(source)


def test_discovered_config_is_protected_from_output_and_cache_is_required(tmp_path):
    source, config, manifest, _, _ = adjacent_fixture(tmp_path)
    service = RepairService(compressor=literal_stream)
    before = config.read_bytes()
    with pytest.raises(RecoveryError, match="外部载荷修复配置"):
        service.repair(source, config, overwrite=True)
    assert config.read_bytes() == before
    manifest.unlink()
    with pytest.raises(RecoveryError, match="恢复清单"):
        service.repair(source, tmp_path / "result.exe")


def test_cli_and_gui_discover_the_same_external_plan(tmp_path, capsys):
    source, config, _, _, _ = adjacent_fixture(tmp_path)
    assert cli.main([str(source), "--inspect"]) == 0
    assert str(config) in capsys.readouterr().out
    controller = ConsoleController(repair_service=RepairService(compressor=literal_stream))
    controller.begin_load(source)
    state = controller.load(source)
    assert state.workflow is WorkflowKind.REPAIR and state.can_act
    assert str(config) in dict(state.details).values()
    controller.begin_action()
    state, output = controller.act(tmp_path / "gui-result.exe")
    assert output and state.status_title == "修复副本已生成"


def test_controller_allows_explicit_plan_and_manifest_selection(tmp_path):
    controller = ConsoleController()
    plan = tmp_path / "plan.json"
    manifest = tmp_path / "manifest.json"
    controller.set_repair_profile(plan)
    controller.set_recovery_manifest(manifest)
    assert controller.recovery_options["repair_profile"] == plan
    assert controller.recovery_options["manifest"] == manifest
    controller.set_repair_profile(None)
    controller.set_recovery_manifest(None)
    assert "repair_profile" not in controller.recovery_options
    assert "manifest" not in controller.recovery_options
