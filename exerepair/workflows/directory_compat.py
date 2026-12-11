"""Process-local PE32 directory, temporary-path and DPI compatibility."""
from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import PureWindowsPath

from ..domain.recovery import RecoveryError, WindowsRuntimeCompat


@dataclass(frozen=True, slots=True)
class DirectoryCompatCode:
    data: bytes
    adapter_offset: int | None
    module_resolver_offset: int
    export_resolver_offset: int
    import_resolver_offset: int


def _literal(name: str, value: str, *, wide: bool = False) -> str:
    raw = (value + "\0").encode("utf-16le" if wide else "ascii")
    return f"{name}:\n.byte " + ",".join(str(byte) for byte in raw)


def validate_windows_compat(options: WindowsRuntimeCompat) -> tuple[str, ...]:
    if type(options.directory_query) is not bool:
        raise RecoveryError("Windows 目录查询选项必须是布尔值")
    if type(options.dpi_aware) is not bool:
        raise RecoveryError("Windows DPI 感知选项必须是布尔值")
    value = options.temp_subdirectory
    if value is None:
        return ()
    if not isinstance(value, str) or not value or "\0" in value:
        raise RecoveryError("Windows 临时子目录必须是非空相对路径")
    path = PureWindowsPath(value)
    if path.drive or path.root or not path.parts:
        raise RecoveryError("Windows 临时子目录必须位于 EXE 所在目录内")
    for part in path.parts:
        if (part in (".", "..") or part.endswith((" ", "."))
                or any(char in '<>:"|?*' or ord(char) < 32 for char in part)
                or PureWindowsPath(part).is_reserved()):
            raise RecoveryError("Windows 临时子目录包含无效路径段")
    if len(str(path).encode("utf-16le")) // 2 >= 1023:
        raise RecoveryError("Windows 临时子目录超过兼容缓冲区")
    return path.parts


def _temporary_path_code(parts: tuple[str, ...]) -> tuple[str, list[tuple[str, str, bool]]]:
    if not parts:
        return "", []
    relative = "\\".join(parts)
    capacity = 1024
    suffix_units = len(relative.encode("utf-16le")) // 2 + 1
    source = f"""
        mov eax, [ebp - 4]
        lea edx, [ebx + filename_name]
        call find_export
        test eax, eax
        jz entry_done
        lea edi, [ebp - 0x880]
        push {capacity}
        push edi
        push 0
        call eax
        test eax, eax
        jz entry_done
        cmp eax, {capacity}
        jae entry_done
        mov esi, eax
    temp_basename:
        test esi, esi
        jz entry_done
        dec esi
        cmp word ptr [edi + esi*2], 0x5c
        jne temp_basename
        inc esi
        cmp esi, {capacity - suffix_units}
        ja entry_done
        lea edi, [edi + esi*2]
        mov [ebp - 40], edi
        mov eax, [ebp - 4]
        lea edx, [ebx + mkdir_name]
        call find_export
        test eax, eax
        jz entry_done
        mov [ebp - 36], eax
        mov eax, [ebp - 4]
        lea edx, [ebx + attrs_name]
        call find_export
        test eax, eax
        jz entry_done
        mov [ebp - 44], eax
    """
    literals = []
    for index in range(len(parts)):
        name = f"temp_directory_{index}"
        prefix = "\\".join(parts[:index + 1])
        units = len((prefix + "\0").encode("utf-16le")) // 2
        literals.append((name, prefix, True))
        source += f"""
            mov edi, [ebp - 40]
            lea esi, [ebx + {name}]
            mov ecx, {units}
            rep movsw
            push 0
            lea ecx, [ebp - 0x880]
            push ecx
            call dword ptr [ebp - 36]
            lea ecx, [ebp - 0x880]
            push ecx
            call dword ptr [ebp - 44]
            cmp eax, -1
            je entry_done
            test eax, 0x10
            jz entry_done
        """
    source += """
        mov eax, [ebp - 4]
        lea edx, [ebx + environment_name]
        call find_export
        test eax, eax
        jz entry_done
        mov [ebp - 48], eax
        lea ecx, [ebp - 0x880]
        push ecx
        lea ecx, [ebx + temp_name]
        push ecx
        call eax
        lea ecx, [ebp - 0x880]
        push ecx
        lea ecx, [ebx + tmp_name]
        push ecx
        call dword ptr [ebp - 48]
    """
    return source, literals


def build_directory_compat(
    code_rva: int, original_entry_rva: int, *, options: WindowsRuntimeCompat | None = None,
) -> DirectoryCompatCode:
    """Keep native queries; retry only a legacy virtual-handle failure.

    Extended query flags and every other NTSTATUS retain native semantics.
    Temporary paths and process DPI awareness are independent opt-in options.
    """
    options = options or WindowsRuntimeCompat(True, ".exerepair\\tmp")
    parts = validate_windows_compat(options)
    if not options.directory_query and not parts and not options.dpi_aware:
        raise RecoveryError("Windows 兼容入口至少需要一个启用的选项")
    try:
        from keystone import KS_ARCH_X86, KS_MODE_32, Ks, KsError
    except ImportError as error:
        raise RecoveryError(
            "当前 Python 环境缺少基础依赖 keystone-engine；请在项目根目录用该 Python 执行 python -m pip install -e ."
        ) from error
    if not 0 <= code_rva < 0x100000000 or not 0 <= original_entry_rva < 0x100000000:
        raise RecoveryError("Windows 目录兼容入口超出 PE32 地址范围")
    original_relative = (original_entry_rva - code_rva) & 0xFFFFFFFF
    # Desktop captures must use the same physical coordinates as the window.
    dpi_setup = """
        lea edx, [ebx + user32_name]
        call find_module
        test eax, eax
        jz dpi_done
        lea edx, [ebx + dpi_name]
        call find_export
        test eax, eax
        jz dpi_done
        call eax
    dpi_done:
    """ if options.dpi_aware else ""
    directory_setup = """
        mov eax, [ebp - 4]
        lea edx, [ebx + protect_name]
        call find_export
        test eax, eax
        jz set_temp
        mov [ebp - 8], eax
        lea edx, [ebx + ntdll_name]
        call find_module
        test eax, eax
        jz set_temp
        mov [ebp - 12], eax
        lea edx, [ebx + query_name]
        call find_export
        test eax, eax
        jz set_temp
        mov eax, [ebp - 12]
        lea edx, [ebx + query_ex_name]
        call find_export
        test eax, eax
        jz set_temp
        mov [ebp - 16], eax
        mov eax, [ebp - 4]
        lea edx, [ebx + query_ex_name]
        call find_import
        test eax, eax
        jz set_temp
        mov [ebp - 20], eax
        mov ecx, [eax]
        cmp ecx, [ebp - 16]
        jne set_temp
        lea ecx, [ebp - 24]
        push ecx
        push 4
        push 4
        push eax
        call dword ptr [ebp - 8]
        test eax, eax
        jz set_temp
        mov eax, [ebp - 20]
        lea edx, [ebx + query_adapter]
        mov [eax], edx
        lea ecx, [ebp - 28]
        push ecx
        push dword ptr [ebp - 24]
        push 4
        push eax
        call dword ptr [ebp - 8]
    """ if options.directory_query else ""
    temp_setup, temp_literals = _temporary_path_code(parts)
    adapter = """
    query_adapter:
        push ebp
        mov ebp, esp
        pushfd
        pushad
        cld
        call adapter_base
    adapter_base:
        pop ebx
        sub ebx, adapter_base
        lea edx, [ebx + ntdll_name]
        call find_module
        test eax, eax
        jz query_failed
        lea edx, [ebx + query_ex_name]
        call find_export
        test eax, eax
        jz query_failed
        push dword ptr [ebp + 0x2c]
        push dword ptr [ebp + 0x28]
        push dword ptr [ebp + 0x24]
        push dword ptr [ebp + 0x20]
        push dword ptr [ebp + 0x1c]
        push dword ptr [ebp + 0x18]
        push dword ptr [ebp + 0x14]
        push dword ptr [ebp + 0x10]
        push dword ptr [ebp + 0x0c]
        push dword ptr [ebp + 8]
        call eax
        cmp eax, 0xc0000010
        jne query_return
        test dword ptr [ebp + 0x28], 0xfffffffc
        jnz query_return
        lea edx, [ebx + ntdll_name]
        call find_module
        test eax, eax
        jz query_failed
        lea edx, [ebx + query_name]
        call find_export
        test eax, eax
        jz query_failed
        mov edx, eax
        mov ecx, [ebp + 0x28]
        mov eax, ecx
        and eax, 1
        push eax
        push dword ptr [ebp + 0x2c]
        shr ecx, 1
        and ecx, 1
        push ecx
        push dword ptr [ebp + 0x24]
        push dword ptr [ebp + 0x20]
        push dword ptr [ebp + 0x1c]
        push dword ptr [ebp + 0x18]
        push dword ptr [ebp + 0x14]
        push dword ptr [ebp + 0x10]
        push dword ptr [ebp + 0x0c]
        push dword ptr [ebp + 8]
        call edx
        jmp query_return
    query_failed:
        mov eax, 0xc000007a
    query_return:
        mov [ebp - 8], eax
        popad
        popfd
        pop ebp
        ret 0x28
    """ if options.directory_query else ""
    source = f"""
        pushfd
        pushad
        cld
        call entry_base
    entry_base:
        pop ebx
        sub ebx, entry_base
        mov ebp, esp
        sub esp, 0x880
        {dpi_setup}
        lea edx, [ebx + kernelbase_name]
        call find_module
        test eax, eax
        jz entry_done
        mov [ebp - 4], eax
        {directory_setup}
    set_temp:
        {temp_setup}
    entry_done:
        mov esp, ebp
        popad
        popfd
        jmp {original_relative}
        {adapter}
    find_module:
        push ebx
        push ecx
        push esi
        push edi
        push ebp
        mov eax, fs:[0x30]
        mov eax, [eax + 0x0c]
        lea esi, [eax + 0x14]
        mov edi, [esi]
    module_next:
        cmp edi, esi
        je module_failed
        mov ebx, [edi + 0x28]
        xor ecx, ecx
    module_compare:
        movzx ebp, byte ptr [edx + ecx]
        test ebp, ebp
        jz module_end_name
        lea eax, [ecx + ecx]
        cmp ax, word ptr [edi + 0x24]
        jae module_advance
        movzx eax, word ptr [ebx + ecx*2]
        or eax, 0x20
        or ebp, 0x20
        cmp eax, ebp
        jne module_advance
        inc ecx
        jmp module_compare
    module_end_name:
        lea eax, [ecx + ecx]
        cmp ax, word ptr [edi + 0x24]
        jne module_advance
        mov eax, [edi + 0x10]
        jmp module_return
    module_advance:
        mov edi, [edi]
        jmp module_next
    module_failed:
        xor eax, eax
    module_return:
        pop ebp
        pop edi
        pop esi
        pop ecx
        pop ebx
        ret
    find_export:
        push ebx
        push ecx
        push esi
        push edi
        mov ebx, eax
        mov eax, [ebx + 0x3c]
        mov esi, [ebx + eax + 0x78]
        test esi, esi
        jz export_failed
        add esi, ebx
        mov ecx, [esi + 0x18]
        mov esi, [esi + 0x20]
        add esi, ebx
    export_next:
        dec ecx
        js export_failed
        mov edi, [esi + ecx*4]
        add edi, ebx
        push ecx
        xor ecx, ecx
    export_compare:
        mov al, [edi + ecx]
        cmp al, [edx + ecx]
        jne export_mismatch
        test al, al
        jz export_match
        inc ecx
        jmp export_compare
    export_mismatch:
        pop ecx
        jmp export_next
    export_match:
        pop ecx
        mov eax, [ebx + 0x3c]
        mov esi, [ebx + eax + 0x78]
        add esi, ebx
        mov edi, [esi + 0x24]
        add edi, ebx
        movzx ecx, word ptr [edi + ecx*2]
        mov edi, [esi + 0x1c]
        add edi, ebx
        mov eax, [edi + ecx*4]
        add eax, ebx
        cmp eax, esi
        jb export_return
        mov ecx, [ebx + 0x3c]
        mov ecx, [ebx + ecx + 0x7c]
        add ecx, esi
        cmp eax, ecx
        jae export_return
    export_failed:
        xor eax, eax
    export_return:
        pop edi
        pop esi
        pop ecx
        pop ebx
        ret
    find_import:
        push ebx
        push ecx
        push esi
        push edi
        push ebp
        mov ebx, eax
        mov ecx, [ebx + 0x3c]
        mov esi, [ebx + ecx + 0x80]
        test esi, esi
        jz import_failed
        add esi, ebx
    import_descriptor:
        cmp dword ptr [esi + 0x0c], 0
        je import_failed
        mov edi, [esi]
        test edi, edi
        jz import_advance_descriptor
        add edi, ebx
        mov ebp, [esi + 0x10]
        add ebp, ebx
    import_thunk:
        mov eax, [edi]
        test eax, eax
        jz import_advance_descriptor
        js import_advance_thunk
        add eax, ebx
        add eax, 2
        push edi
        push ecx
        mov edi, eax
        xor ecx, ecx
    import_compare:
        mov al, [edi + ecx]
        cmp al, [edx + ecx]
        jne import_mismatch
        test al, al
        jz import_match
        inc ecx
        jmp import_compare
    import_mismatch:
        pop ecx
        pop edi
    import_advance_thunk:
        add edi, 4
        add ebp, 4
        jmp import_thunk
    import_match:
        pop ecx
        pop edi
        mov eax, ebp
        jmp import_return
    import_advance_descriptor:
        add esi, 0x14
        jmp import_descriptor
    import_failed:
        xor eax, eax
    import_return:
        pop ebp
        pop edi
        pop esi
        pop ecx
        pop ebx
        ret
    """
    literals = (
        ("kernelbase_name", "kernelbase.dll", False), ("ntdll_name", "ntdll.dll", False),
        ("protect_name", "VirtualProtect", False), ("query_name", "NtQueryDirectoryFile", False),
        ("query_ex_name", "NtQueryDirectoryFileEx", False),
        ("filename_name", "GetModuleFileNameW", False), ("mkdir_name", "CreateDirectoryW", False),
        ("attrs_name", "GetFileAttributesW", False),
        ("environment_name", "SetEnvironmentVariableW", False),
        ("temp_name", "TEMP", True), ("tmp_name", "TMP", True),
    )
    if options.dpi_aware:
        literals += (("user32_name", "user32.dll", False), ("dpi_name", "SetProcessDPIAware", False))
    source += "\n".join(_literal(name, value, wide=wide) for name, value, wide in (*literals, *temp_literals))
    source += f"\n.long {'query_adapter' if options.directory_query else '0'}, find_module, find_export, find_import\n"
    try:
        encoded, _ = Ks(KS_ARCH_X86, KS_MODE_32).asm(source)
    except KsError as error:
        raise RecoveryError(f"Windows 目录兼容机器码生成失败：{error}") from error
    data = bytes(encoded)
    offsets = struct.unpack_from("<4I", data, len(data) - 16)
    if (not all(0 < offset < len(data) - 16 for offset in offsets[1:])
            or (options.directory_query and not 0 < offsets[0] < len(data) - 16)):
        raise RecoveryError("Windows 目录兼容代码布局无效")
    return DirectoryCompatCode(data, offsets[0] or None, *offsets[1:])
