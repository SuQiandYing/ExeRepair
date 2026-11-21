from __future__ import annotations

from dataclasses import replace
import os

import pytest

from exerepair.adapters.enigma_search import search_salt
from exerepair.formats.enigma import EnigmaFormatError
from exerepair.formats.enigma_common import crc32, decipher, section_key
from exerepair.formats.enigma_unpack import Descriptor, StoredSection
from tests.test_enigma_recovery import literal_stream


def section_for(salt: int, compressed: bool) -> StoredSection:
    data = bytes(range(256))
    packed = literal_stream(data) if compressed else data[:23]
    seed = bytes(range(16))
    descriptor = Descriptor(
        0,
        True,
        9 if compressed else 8,
        len(packed),
        len(data) if compressed else len(packed),
        0x1000,
        0x60000020,
        seed,
        crc32(packed),
    )
    return StoredSection(descriptor, decipher(packed, section_key(seed, salt)))


@pytest.mark.parametrize("salt", [0, 17, 0xFFFFFFFF])
@pytest.mark.parametrize("compressed", [False, True])
def test_cpu_checks_crc_for_short_or_uncompressed_sections(salt, compressed):
    section = section_for(salt, compressed)
    start = max(0, salt - 2)
    assert (
        search_salt(
            (section,), start=start, count=min(5, (1 << 32) - start), backend="cpu"
        )
        == salt
    )


def test_explicit_opencl_never_falls_back_for_unsupported_prefix_input():
    with pytest.raises(EnigmaFormatError, match="OpenCL.*compressed"):
        search_salt((section_for(17, False),), start=16, count=3, backend="opencl")


def test_auto_only_falls_back_when_a_device_cannot_search(monkeypatch):
    from exerepair.adapters import enigma_search

    calls = []

    def unavailable(*args):
        calls.append(args[-1])
        raise RuntimeError("no device")

    monkeypatch.setattr(enigma_search, "_scan_with_gpu", unavailable)
    section = section_for(17, False)
    assert search_salt((section,), backend="auto", start=16, count=3) == 17
    assert calls == ["cuda", "wgpu"]

    calls.clear()
    monkeypatch.setattr(enigma_search, "_scan_with_gpu", lambda *args: None)
    monkeypatch.setattr(
        enigma_search,
        "_scan_with_cpu",
        lambda *args: pytest.fail("a completed range must not be searched again"),
    )
    with pytest.raises(EnigmaFormatError, match="no salt"):
        search_salt((section,), backend="auto", start=16, count=3)


@pytest.mark.skipif(
    os.environ.get("EXEREPAIR_TEST_GPU") != "1",
    reason="set EXEREPAIR_TEST_GPU=1 to test device backends",
)
@pytest.mark.parametrize("backend", ["cuda", "wgpu"])
def test_device_endpoints_input_reuse_and_complete_host_verification(backend):
    from exerepair.adapters.gpu_filter import CudaFilter, WebGPUFilter

    engine = CudaFilter() if backend == "cuda" else WebGPUFilter()
    try:
        for salt in (0, 17, 0xFFFFFFFF):
            for compressed in (False, True):
                section = section_for(salt, compressed)
                start = max(0, salt - 2)
                count = min(5, (1 << 32) - start)
                assert engine.scan(section, start, count)[salt - start]
                assert engine.scan(section, salt, 1)[0]
        engine.close()
        engine.close()
        with pytest.raises(RuntimeError, match="closed"):
            engine.scan(section, salt, 1)
    finally:
        engine.close()
    section = section_for(17, False)
    bad = StoredSection(
        replace(section.descriptor, index=1), section_for(18, False).ciphertext
    )
    with pytest.raises(EnigmaFormatError, match="no salt"):
        search_salt((section, bad), backend=backend, start=16, count=3)
