from __future__ import annotations

import importlib.util
import struct
import subprocess
import sys

import pytest

from exerepair.domain.recovery import RecoveryError, WindowsRuntimeCompat
from exerepair.workflows.directory_compat import build_directory_compat


def _verify_directory_compat(flags, relocated=False, wrong_slot=False, native_status=0xC0000010,
                             directory=True, temp=".exerepair\\tmp", directory_ok=True,
                             game_path="Q:\\games\\任意程序.exe", filename_truncated=False,
                             dpi=False, user32_loaded=True, dpi_export=True, dpi_result=1):
    import unicorn
    from unicorn import x86_const as r

    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
    code_base = 0x18000000 if relocated else 0x10000000
    stack, peb, ldr, kb, nt = 0x20000000, 0x30000000, 0x30001000, 0x40000000, 0x50000000
    user32 = 0x60000000
    stop = code_base - 0x2000
    for address, size in ((0, 0x1000), (code_base - 0x2000, 0x4000), (stack, 0x8000),
                          (peb, 0x4000), (kb, 0x5000), (nt, 0x5000), (user32, 0x5000)):
        uc.mem_map(address, size)
    code = build_directory_compat(0x3000, 0x1000,
                                  options=WindowsRuntimeCompat(directory, temp, dpi_aware=dpi))
    uc.mem_write(code_base, code.data)

    def u32(address, value):
        uc.mem_write(address, struct.pack("<I", value))

    def module(base, names):
        image = bytearray(0x4000)
        struct.pack_into("<I", image, 0x3C, 0x100)
        struct.pack_into("<II", image, 0x178, 0x1000, 0x500)
        struct.pack_into("<IIII", image, 0x1018, len(names), 0x1800, 0x1840, 0x1880)
        # NumberOfNames, AddressOfFunctions, AddressOfNames, AddressOfNameOrdinals.
        cursor = 0x1900
        functions = {}
        for index, name in enumerate(names):
            raw = name.encode("ascii") + b"\0"
            struct.pack_into("<I", image, 0x1800 + index * 4, 0x2000 + index * 0x40)
            struct.pack_into("<I", image, 0x1840 + index * 4, cursor)
            struct.pack_into("<H", image, 0x1880 + index * 2, index)
            image[cursor:cursor + len(raw)] = raw
            cursor += len(raw)
            functions[name] = base + 0x2000 + index * 0x40
        uc.mem_write(base, bytes(image))
        return functions

    apis = module(kb, ["VirtualProtect", "GetModuleFileNameW", "CreateDirectoryW",
                       "GetFileAttributesW", "SetEnvironmentVariableW"])
    nt_apis = module(nt, ["NtQueryDirectoryFile", "NtQueryDirectoryFileEx"])
    user32_apis = module(user32, ["SetProcessDPIAware"] if dpi_export else [])
    u32(kb + 0x180, 0x1600)
    uc.mem_write(kb + 0x1600, struct.pack("<5I", 0x1700, 0, 0, 0x16C0, 0x1780))
    uc.mem_write(kb + 0x16C0, b"ntdll.dll\0")
    u32(kb + 0x1700, 0x1740)
    uc.mem_write(kb + 0x1740, b"\0\0NtQueryDirectoryFileEx\0")
    original_slot = nt_apis["NtQueryDirectoryFileEx"] + (4 if wrong_slot else 0)
    u32(kb + 0x1780, original_slot)
    u32(0x30, peb)
    u32(peb + 0x0C, ldr)
    head = ldr + 0x14
    u32(head, ldr + 0x100)
    modules = [(kb, "KERNELBASE.DLL"), (nt, "ntdll.dll")]
    if user32_loaded:
        modules.append((user32, "USER32.dll"))
    for index, (base, name) in enumerate(modules):
        record, text = ldr + 0x100 * (index + 1), ldr + 0x500 + 0x100 * index
        next_record = record + 0x100 if index + 1 < len(modules) else head
        u32(record, next_record)
        u32(record + 0x10, base)
        uc.mem_write(record + 0x24, struct.pack("<HH", len(name) * 2, len(name) * 2 + 2))
        u32(record + 0x28, text)
        uc.mem_write(text, (name + "\0").encode("utf-16le"))

    calls = []
    exports = {address: name for name, address in {**apis, **nt_apis, **user32_apis}.items()}

    def text(address):
        chars = bytearray()
        while True:
            value = bytes(uc.mem_read(address + len(chars), 2))
            if value == b"\0\0":
                return chars.decode("utf-16le")
            chars.extend(value)

    def native(_uc, address, _size, _data):
        if address not in exports:
            return
        name = exports[address]
        counts = {"VirtualProtect": 4, "GetModuleFileNameW": 3, "CreateDirectoryW": 2,
                  "GetFileAttributesW": 1, "SetEnvironmentVariableW": 2,
                  "NtQueryDirectoryFile": 11, "NtQueryDirectoryFileEx": 10,
                  "SetProcessDPIAware": 0}
        sp = uc.reg_read(r.UC_X86_REG_ESP)
        values = struct.unpack(f"<{counts[name] + 1}I", bytes(uc.mem_read(sp, (counts[name] + 1) * 4)))
        return_address, args = values[0], values[1:]
        calls.append((name, args))
        result = 1
        if name == "SetProcessDPIAware":
            result = dpi_result
            uc.reg_write(r.UC_X86_REG_ECX, 0xBAD001)
            uc.reg_write(r.UC_X86_REG_EDX, 0xBAD002)
        elif name == "VirtualProtect":
            u32(args[3], 2)
        elif name == "GetModuleFileNameW":
            uc.mem_write(args[1], (game_path + "\0").encode("utf-16le"))
            result = args[2] if filename_truncated else len(game_path.encode("utf-16le")) // 2
        elif name == "GetFileAttributesW":
            result = 0x10 if directory_ok else 0xFFFFFFFF
        elif name == "SetEnvironmentVariableW":
            assert text(args[0]) in ("TEMP", "TMP")
            assert text(args[1]) == game_path.rsplit("\\", 1)[0] + "\\" + temp.replace("/", "\\")
        elif name.startswith("NtQuery"):
            result = native_status if name.endswith("Ex") else 0x80000006
        uc.reg_write(r.UC_X86_REG_EAX, result)
        uc.reg_write(r.UC_X86_REG_ESP, sp + (counts[name] + 1) * 4)
        uc.reg_write(r.UC_X86_REG_EIP, return_address)

    uc.hook_add(unicorn.UC_HOOK_CODE, native)
    sp = stack + 0x7000
    saved = {r.UC_X86_REG_EAX: 0x13579BDF, r.UC_X86_REG_EBX: 0x11223344,
             r.UC_X86_REG_ECX: 0x2468ACE0, r.UC_X86_REG_EDX: 0x55667788,
             r.UC_X86_REG_ESI: 0x99AABBCC, r.UC_X86_REG_EDI: 0xDDEEFF00,
             r.UC_X86_REG_EBP: 0x12344321, r.UC_X86_REG_ESP: sp,
             r.UC_X86_REG_EFLAGS: 0x602}
    for register, value in saved.items():
        uc.reg_write(register, value)
    uc.emu_start(code_base, stop, count=50000)
    assert uc.reg_read(r.UC_X86_REG_EIP) == stop
    for register, value in saved.items():
        assert uc.reg_read(register) == value
    slot = struct.unpack("<I", bytes(uc.mem_read(kb + 0x1780, 4)))[0]
    assert slot == (original_slot if wrong_slot or not directory else code_base + code.adapter_offset)
    assert sum(name == "VirtualProtect" for name, _ in calls) == (0 if wrong_slot or not directory else 2)
    expected_temp = temp is not None and directory_ok and not filename_truncated
    assert sum(name == "SetEnvironmentVariableW" for name, _ in calls) == (2 if expected_temp else 0)
    assert sum(name == "SetProcessDPIAware" for name, _ in calls) == int(dpi and user32_loaded and dpi_export)
    if dpi and user32_loaded and dpi_export:
        assert calls[0] == ("SetProcessDPIAware", ())
    if wrong_slot or not directory:
        return

    calls.clear()
    arguments = (0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 4096, 3, flags, 0x77)
    uc.mem_write(sp, struct.pack("<11I", stop, *arguments))
    for register, value in saved.items():
        uc.reg_write(register, value)
    uc.emu_start(slot, stop, count=50000)
    expected = [("NtQueryDirectoryFileEx", arguments)]
    fallback = native_status == 0xC0000010 and flags & ~3 == 0
    if fallback:
        expected.append(("NtQueryDirectoryFile", (*arguments[:8], int(bool(flags & 2)), arguments[9], flags & 1)))
    assert calls == expected
    for register, value in saved.items():
        if register == r.UC_X86_REG_EAX:
            value = 0x80000006 if fallback else native_status
        elif register == r.UC_X86_REG_ESP:
            value += 44
        assert uc.reg_read(register) == value


@pytest.mark.parametrize("flags,relocated,wrong_slot", [
    (0, False, False), (1, False, False), (2, True, False), (3, False, False),
    (8, True, False), (2, True, True),
])
def test_startup_and_directory_bridge_preserve_windows_abi(flags, relocated, wrong_slot):
    if any(importlib.util.find_spec(name) is None for name in ("unicorn", "keystone")):
        pytest.skip("optional native code verification dependencies not installed")
    result = subprocess.run([sys.executable, "-B", "-c", (
        "from tests.test_directory_compat import _verify_directory_compat; "
        f"_verify_directory_compat({flags}, {relocated}, {wrong_slot})"
    )], capture_output=True, check=False)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert not result.stderr, result.stderr.decode(errors="replace")


@pytest.mark.parametrize("values", [
    {"native_status": 0}, {"native_status": 0x80000006}, {"native_status": 0xC0000022},
    {"temp": None}, {"directory": False, "temp": "缓存/运行/临时"},
    {"temp": "缓存/运行/临时", "game_path": "Q:\\安装目录\\含空格 😀\\Another.exe"},
    {"temp": "cache/tmp", "game_path": "Q:\\" + "a" * 260 + "\\Another.exe"},
    {"directory_ok": False}, {"filename_truncated": True},
])
def test_windows_compat_preserves_native_results_and_independent_temp_policy(values):
    if any(importlib.util.find_spec(name) is None for name in ("unicorn", "keystone")):
        pytest.skip("optional native code verification dependencies not installed")
    result = subprocess.run([sys.executable, "-B", "-c", (
        "from tests.test_directory_compat import _verify_directory_compat; "
        f"_verify_directory_compat(3, **{values!r})"
    )], capture_output=True, check=False)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert not result.stderr, result.stderr.decode(errors="replace")


@pytest.mark.parametrize("values", [
    {"dpi": True}, {"dpi": True, "relocated": True},
    {"dpi": True, "directory": False, "temp": None},
    {"dpi": True, "directory": False, "temp": "cache/tmp"},
    {"dpi": True, "user32_loaded": False}, {"dpi": True, "dpi_export": False},
    {"dpi": True, "dpi_result": 0},
])
def test_dpi_startup_preserves_abi_and_other_compatibility_options(values):
    if any(importlib.util.find_spec(name) is None for name in ("unicorn", "keystone")):
        pytest.skip("optional native code verification dependencies not installed")
    result = subprocess.run([sys.executable, "-B", "-c", (
        "from tests.test_directory_compat import _verify_directory_compat; "
        f"_verify_directory_compat(3, **{values!r})"
    )], capture_output=True, check=False)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert not result.stderr, result.stderr.decode(errors="replace")


@pytest.mark.parametrize("value", [0, 1, "true", None])
def test_dpi_policy_requires_boolean(value):
    with pytest.raises(RecoveryError, match="布尔值"):
        build_directory_compat(0x3000, 0x1000, options=WindowsRuntimeCompat(dpi_aware=value))


@pytest.mark.parametrize("path", ["", ".", "../tmp", "cache/../tmp", "C:\\tmp", "\\tmp",
                                  "cache/NUL", "cache/bad.", "cache/bad ", "cache/x:y", "cache/x\0y"])
def test_temp_policy_rejects_absolute_escaping_and_invalid_paths(path):
    with pytest.raises(RecoveryError):
        build_directory_compat(0x3000, 0x1000, options=WindowsRuntimeCompat(temp_subdirectory=path))
