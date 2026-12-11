from __future__ import annotations

import json
import os
import struct
import zlib
from dataclasses import replace

import pytest

from exerepair import cli
from exerepair.api import load_repair_profile, repair_profile_document
from exerepair.application.recovery import RepairService, save_payload_manifest
from exerepair.domain.recovery import (
    GuardedEngineEdit,
    PayloadSpec,
    RecoveredPayload,
    RecoveryError,
    WindowsRuntimeCompat,
)
from exerepair.formats.enigma import PEImage, bcj_transform
from exerepair.ui.viewmodel import ConsoleController, WorkflowKind
from exerepair.workflows.profiles import PROFILES
from exerepair.workflows.repair import apply_binary_patch, build_repair, sha256
from tests.helpers import make_pe
from tests.test_enigma_bootstrap import _decoder
from tests.test_enigma_recovery import literal_stream
from tests.test_runtime_repair import gate_fixture


def payload_repair_fixture(image_base=0x500000):
    engine = make_pe(32, raw_size=0x800)
    optional = 0x98
    for offset, value in ((0x10, 0x1000), (0x1C, image_base), (0x20, 0x1000),
                          (0x24, 0x200), (0x38, 0x2000), (0x3C, 0x200)):
        struct.pack_into("<I", engine, optional + offset, value)
    gate, gate_profile = gate_fixture()
    for index, offset in ((1, 0x500), (2, 0x548)):
        old = gate_profile.predicate_record_offset if index == 1 else gate_profile.true_record_offset
        engine[offset:offset + 72] = gate[old:old + 72]
        struct.pack_into("<I", engine, 0x400 + index * 4, offset)
    for index, offset, operand in ((0, 0x590, 0x1111), (3, 0x5D8, 0x2222)):
        struct.pack_into("<I", engine, 0x400 + index * 4, offset)
        struct.pack_into("<I", engine, offset, 0x60)
        struct.pack_into("<I", engine, offset + 12, 0x90)
        struct.pack_into("<I", engine, offset + 28, operand)
    engine = bcj_transform(engine, encode=True)
    packed = literal_stream(engine).ljust(0x1000, b"\0")
    assert len(packed) == 0x1000
    encrypted = b"".join(struct.pack("<I", value[0] ^ 0x76543210) for value in struct.iter_unpack("<I", packed))
    original = make_pe(32, raw_size=0x2000)
    for offset, value in ((0x10, 0x1000), (0x1C, image_base), (0x20, 0x1000),
                          (0x24, 0x200), (0x38, 0x3000), (0x3C, 0x200)):
        struct.pack_into("<I", original, optional + offset, value)
    code = bytearray(0x2000)
    code[:38] = (b"\xeb\x08" + bytes(8) + b"\x60\xe8\0\0\0\0\x5d\x81\xed\x10\0\0\0\x81\xed"
                + struct.pack("<I", 0x1000) + b"\xe9\x04\0\0\0" + bytes(4))
    decoder = _decoder(0x100, 0x100, 0x9B)
    code[0x26:0x26 + len(decoder)] = decoder
    package = (b"The Enigma Protector version 1.31\0"
               + b"\x68" + struct.pack("<I", 0x1000) + b"\x68" + struct.pack("<I", 0x1800)
               + b"\x01\x2c\x24\x68" + struct.pack("<I", 0x76543210) + b"\xe8")
    code[0x100:0x100 + len(package)] = package
    for index in range(0x100, 0x200):
        code[index] ^= 0x9B
    code[0x800:0x1800] = encrypted
    original[0x200:] = code
    original = bytes(original)
    payload = b"portable recovered payload\0"
    spec = PayloadSpec(0x1700, 0x900, len(payload), 11, zlib.crc32(payload), sha256(payload))
    profile = replace(gate_profile, name="portable-synthetic", baseline_sha256=sha256(original),
                      baseline_size=len(original), engine_sha256=sha256(engine), engine_base_delta=0x2000,
                      vm_table_offset=0x400, predicate_record_offset=0x500, true_record_offset=0x548,
                      ksa_index=0, prga_index=3, ksa_operand=0x1111, prga_operand=0x2222,
                      native_call_target_type=0x90, payloads=(spec,))
    return original, profile, (RecoveredPayload(spec, payload),)


@pytest.fixture
def external(tmp_path):
    original, profile, payloads = payload_repair_fixture()
    source = tmp_path / "any-name.exe"
    source.write_bytes(original)
    config = tmp_path / "profile.json"
    config.write_text(json.dumps(repair_profile_document(profile)), encoding="utf-8")
    manifest = save_payload_manifest(tmp_path / "cache", original, profile, payloads)
    return source, config, manifest, original, profile, payloads


def test_external_payload_config_builds_at_another_image_base_without_registration(external, tmp_path):
    source, config, manifest, original, profile, _ = external
    loaded = load_repair_profile(config)
    assert RepairService().inspect(source, repair_profile=config).profile == loaded
    output = tmp_path / "result.exe"
    result = RepairService(compressor=literal_stream).repair(source, output, repair_profile=config, manifest=manifest)
    assert source.read_bytes() == original
    assert PEImage.parse(output.read_bytes()).image_base == 0x500000
    assert apply_binary_patch(original, json.loads(result.diff_path.read_text())) == output.read_bytes()
    assert not any(candidate.baseline_sha256 == profile.baseline_sha256 for candidate in PROFILES)
    report = json.loads(result.verification_path.read_text())
    assert report["external_profile"] == str(config)
    assert report["runtime_copy_abi"]["destination_register"] == "esi"
    assert report["runtime_launch_verified"] is False


@pytest.mark.parametrize("dpi", [False, True])
def test_external_dpi_policy_round_trips_and_installs_an_independent_entry(external, dpi):
    _, config, _, original, profile, payloads = external
    windows = WindowsRuntimeCompat(dpi_aware=dpi)
    data = repair_profile_document(replace(profile, windows_compat=windows))
    config.write_text(json.dumps(data), encoding="utf-8")
    loaded = load_repair_profile(config)
    assert loaded.windows_compat == windows
    built = build_repair(original, loaded, payloads, literal_stream)
    pe = PEImage.parse(built.data)
    report = built.report
    assert report["windows_dpi_aware_enabled"] is dpi
    assert report["dpi_awareness_policy"] == ("system-aware-before-original-entry" if dpi else None)
    assert report["windows_directory_compat_enabled"] is False
    assert report["runtime_temp_scope"] is None
    assert (pe.entry_rva != PEImage.parse(original).entry_rva) is dpi


def test_external_legacy_windows_policy_defaults_to_dpi_unaware(external):
    _, config, _, _, profile, _ = external
    data = repair_profile_document(profile)
    data["windows_compat"] = {"directory_query": True, "temp_subdirectory": ".exerepair/tmp"}
    config.write_text(json.dumps(data), encoding="utf-8")
    assert load_repair_profile(config).windows_compat.dpi_aware is False


@pytest.mark.parametrize("value", [0, 1, "true", None])
def test_external_dpi_policy_requires_boolean(external, value):
    _, config, _, _, profile, _ = external
    data = repair_profile_document(profile)
    data["windows_compat"] = {"dpi_aware": value}
    config.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(RecoveryError, match="布尔值"):
        load_repair_profile(config)


def test_external_payload_config_rejects_wrong_identity_before_compressor_and_publication(external, tmp_path):
    source, config, manifest, original, _, _ = external
    source.write_bytes(original + b"changed")
    with pytest.raises(RecoveryError, match="SHA-256"):
        RepairService(compressor=lambda _: pytest.fail("compressor called")).repair(
            source, tmp_path / "output.exe", repair_profile=config, manifest=manifest)
    assert not (tmp_path / "output.exe").exists()


@pytest.mark.parametrize("field,value", [(0x38, 0xFFFFFFFF), (4, 0xFFFFFFFF)])
def test_payload_builder_rejects_pe32_size_overflow_before_compression(field, value):
    original, profile, payloads = payload_repair_fixture(image_base=0)
    broken = bytearray(original)
    struct.pack_into("<I", broken, 0x98 + field, value)
    original = bytes(broken)
    profile = replace(profile, baseline_sha256=sha256(original))
    with pytest.raises(RecoveryError, match="PE32"):
        build_repair(original, profile, payloads, lambda _: pytest.fail("compressor called"))


def oversized_container_fixture(raw_size, final_virtual_size):
    original, profile, payloads = payload_repair_fixture()
    data = bytearray(original)
    table = 0x178
    data.extend(bytes(0x200 + raw_size - len(data)))
    data.extend(bytes(0x200))
    struct.pack_into("<H", data, 0x80 + 6, 2)
    struct.pack_into("<I", data, table + 8, 0x1000)
    struct.pack_into("<I", data, table + 16, raw_size)
    struct.pack_into("<8sIIIIIIHHI", data, table + 40, b".data\0\0\0",
                     final_virtual_size, 0x2000, 0x200, 0x200 + raw_size, 0, 0, 0, 0, 0xC0000040)
    original = bytes(data)
    return original, replace(profile, baseline_sha256=sha256(original), baseline_size=len(original)), payloads


@pytest.mark.parametrize("raw_size", [0x4000, 0x6000])
@pytest.mark.parametrize("final_virtual_size", [0, 0x1000])
def test_new_section_uses_mapped_extent_of_oversized_protector_container(raw_size, final_virtual_size):
    original, profile, payloads = oversized_container_fixture(raw_size, final_virtual_size)
    built = build_repair(original, profile, payloads, literal_stream)
    pe = PEImage.parse(built.data)
    assert pe.sections[-1].virtual_address == 0x3000
    assert pe.size_of_image == 0x4000
    assert pe.sections[0].raw_size == raw_size
    assert pe.sections[-1].raw_offset >= len(original)
    assert apply_binary_patch(original, built.patch) == built.data


def _windows_image_mapping_error(path):
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileMappingW.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                                         wintypes.DWORD, wintypes.DWORD, wintypes.LPCWSTR]
    kernel.CreateFileMappingW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    with path.open("rb") as stream:
        mapping = kernel.CreateFileMappingW(msvcrt.get_osfhandle(stream.fileno()), None, 0x1000002, 0, 0, None)
        if not mapping:
            return ctypes.get_last_error()
        kernel.CloseHandle(mapping)
    return 0


@pytest.mark.skipif(os.name != "nt", reason="Windows image-loader regression")
def test_windows_loader_accepts_repair_with_oversized_raw_container(tmp_path):
    original, profile, payloads = oversized_container_fixture(0x4000, 0x1000)
    built = build_repair(original, profile, payloads, literal_stream)
    output = tmp_path / "valid.exe"
    output.write_bytes(built.data)
    assert _windows_image_mapping_error(output) == 0

    invalid = bytearray(built.data)
    struct.pack_into("<I", invalid, 0x178 + 2 * 40 + 12, 0x5000)
    struct.pack_into("<I", invalid, 0x98 + 0x38, 0x6000)
    broken = tmp_path / "virtual-gap.exe"
    broken.write_bytes(invalid)
    assert _windows_image_mapping_error(broken) == 193


def test_external_explicit_gate_rejects_unused_predicate_fields(external):
    _, config, _, _, profile, _ = external
    spec = GuardedEngineEdit(0x900, b"\0", b"\1", "synthetic continuation")
    data = repair_profile_document(replace(profile, preserve_predicate=True, engine_edits=(spec,)))
    data["gate"]["predicate_index"] = 1
    config.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(RecoveryError, match="explicit"):
        load_repair_profile(config)


def test_external_payload_plan_needs_evidence_and_protects_config_and_manifest(external, tmp_path):
    source, config, manifest, original, _, _ = external
    service = RepairService(compressor=literal_stream)
    with pytest.raises(RecoveryError, match="恢复清单"):
        service.repair(source, tmp_path / "output.exe", repair_profile=config)
    for protected, expected in ((config, "外部载荷修复配置"), (manifest, "恢复清单")):
        data = protected.read_bytes()
        with pytest.raises(RecoveryError, match=expected):
            service.repair(source, protected, repair_profile=config, manifest=manifest, overwrite=True)
        alias = tmp_path / (protected.stem + "-alias.exe")
        os.link(protected, alias)
        with pytest.raises(RecoveryError, match=expected):
            service.repair(source, alias, repair_profile=config, manifest=manifest, overwrite=True)
        assert protected.read_bytes() == data
    assert source.read_bytes() == original


def test_explicit_gate_edit_cannot_overlap_a_native_copy_call(external, tmp_path):
    source, config, manifest, _, profile, _ = external
    spec = GuardedEngineEdit(profile.ksa_index, struct.pack("<I", profile.ksa_operand),
                             struct.pack("<I", profile.ksa_operand), "conflicting KSA operand",
                             anchor="vm_record", displacement=28)
    config.write_text(json.dumps(repair_profile_document(replace(profile, preserve_predicate=True,
                                                               engine_edits=(spec,)))), encoding="utf-8")
    with pytest.raises(RecoveryError, match="重叠"):
        RepairService(compressor=literal_stream).repair(source, tmp_path / "output.exe",
                                                        repair_profile=config, manifest=manifest)
    assert not (tmp_path / "output.exe").exists()


@pytest.mark.parametrize("damage", ["unknown", "missing", "nested", "digest", "bool-integer", "empty-payloads",
                                     "duplicate-rva", "same-call", "copy-register", "temp-path", "gate", "explicit-empty"])
def test_external_payload_config_rejects_malformed_data(external, damage):
    _, config, _, _, profile, _ = external
    data = repair_profile_document(profile)
    if damage == "unknown":
        data["extra"] = True
    elif damage == "missing":
        del data["engine_sha256"]
    elif damage == "nested":
        data["copy_abi"]["extra"] = True
    elif damage == "digest":
        data["baseline_sha256"] = "invalid"
    elif damage == "bool-integer":
        data["vm_table_count"] = True
    elif damage == "empty-payloads":
        data["payloads"] = []
    elif damage == "duplicate-rva":
        data["payloads"].append(dict(data["payloads"][0]))
    elif damage == "same-call":
        data["prga_index"] = data["ksa_index"]
    elif damage == "copy-register":
        data["copy_abi"]["destination_register"] = "esp"
    elif damage == "temp-path":
        data["windows_compat"] = {"temp_subdirectory": "../tmp"}
    elif damage == "gate":
        data["gate"]["mode"] = "unknown"
    else:
        data["gate"]["mode"] = "explicit"
    config.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(RecoveryError):
        load_repair_profile(config)


@pytest.mark.parametrize("value,pattern", [(b"{}", "缺少"), (b"[]", "对象"),
                                          (b'{"name":"a","name":"b"}', "重复"),
                                          (b"\xff", "UTF-8 JSON"), (b" " * 1048577, "大小")],
                         ids=["missing-fields", "array-root", "duplicate-key", "invalid-utf8", "oversized"])
def test_external_payload_config_bounds_json_and_rejects_duplicates(tmp_path, value, pattern):
    config = tmp_path / "invalid.json"
    config.write_bytes(value)
    with pytest.raises(RecoveryError, match=pattern):
        load_repair_profile(config)


def test_cli_and_controller_route_external_payload_config_without_container_fallback(external, monkeypatch, capsys):
    source, config, manifest, _, profile, _ = external
    monkeypatch.setattr(cli.ContainerService, "load", lambda *_: pytest.fail("container fallback"))
    assert cli.main([str(source), "--inspect", "--repair-profile", str(config)]) == 0
    assert profile.name in capsys.readouterr().out
    controller = ConsoleController(repair_service=RepairService(compressor=literal_stream),
                                   recovery_options={"repair_profile": config, "manifest": manifest})
    controller.begin_load(source)
    state = controller.load(source)
    assert state.workflow is WorkflowKind.REPAIR and state.can_act
    source.write_bytes(b"changed")
    controller.begin_load(source)
    assert controller.load(source).status_title == "外部配置检查失败"


@pytest.mark.parametrize("mode", ["--enigma", "--run", "--disc-profile"])
def test_cli_rejects_conflicting_external_profile_modes(external, mode):
    source, config, _, _, _, _ = external
    arguments = [str(source), "--repair-profile", str(config), mode]
    if mode == "--disc-profile":
        arguments.append(str(config))
    with pytest.raises(SystemExit):
        cli.main(arguments)


def test_cli_passes_external_payload_plan_to_gui(external, monkeypatch):
    source, config, _, _, _, _ = external
    observed = {}

    def gui(path, *, recovery_options):
        observed.update(path=path, options=recovery_options)
        return 0

    monkeypatch.setattr("exerepair.ui.main", gui)
    assert cli.main([str(source), "--gui", "--repair-profile", str(config)]) == 0
    assert observed["options"]["repair_profile"] == config
