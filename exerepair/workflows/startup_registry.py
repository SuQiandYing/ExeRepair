"""Installation compatibility at observed main-image calls, without polling."""
from __future__ import annotations

from ..domain.recovery import DiscCheckProfile, RecoveryError


def validate_startup_registry(profile: DiscCheckProfile) -> None:
    spec = profile.startup_registry
    if spec is None or not spec.open_calls or not spec.query_calls:
        raise RecoveryError("安装注册表调用证据不完整")
    if profile.registry_open_slot_rva is not None or profile.portable_setup is not None:
        raise RecoveryError("安装注册表兼容不能混用其他安装机制")
    if not profile.entry_bytes or not profile.region_patch_sites:
        raise RecoveryError("安装兼容需要入口和地区检查证据")
    if not spec.directory_values or set(spec.directory_values) & set(spec.setup_values):
        raise RecoveryError("安装注册表值配置无效")
    encoding = "utf-16le" if spec.wide else "ascii"
    try:
        for value in (*spec.directory_values, *spec.setup_values):
            if not value or "\0" in value:
                raise RecoveryError("安装注册表值名无效")
            value.encode(encoding)
    except UnicodeError as error:
        raise RecoveryError("安装注册表值名编码无效") from error
    for ret, guard in (*spec.open_calls, *spec.query_calls):
        if not guard or not 0x1000 <= ret - len(guard) < ret <= spec.image_size:
            raise RecoveryError("安装注册表调用保护范围无效")
    ranges = []
    for rva, before, after in profile.region_patch_sites:
        if not before or len(before) != len(after) or not 0x1000 <= rva <= spec.image_size-len(before):
            raise RecoveryError("安装兼容地区补丁范围无效")
        if any(rva < end and start < rva+len(before) for start,end in ranges):
            raise RecoveryError("安装兼容地区补丁重叠")
        ranges.append((rva,rva+len(before)))


def startup_registry_helper(
    profile: DiscCheckProfile, code_va: int, state_va: int, original_entry_va: int,
) -> tuple[bytes, bytes, dict]:
    """Build stdcall A/W hooks; Win32 addresses are resolved in the child.

    Export dispatch hooks are installed before the packed entry runs. Only
    recorded main-image callers receive values. Language patches are applied
    synchronously at the first installation call, after unpacking finishes.
    """
    from keystone import Ks, KS_ARCH_X86, KS_MODE_32, KsError

    validate_startup_registry(profile)
    spec = profile.startup_registry
    wide = spec.wide
    unit = 2 if wide else 1
    suffix = "W" if wide else "A"
    state = bytearray(0x11000)
    gp, vp, flush, module_path, load_library = (state_va+i*4 for i in range(5))
    kernel_base, old_protect, scratch, length, patched = (state_va+0x20+i*4 for i in range(5))
    originals = [state_va+0x40+i*4 for i in range(3)]
    fake = state_va+0x50
    directory = state_va+0x1000
    cursor = 0x100

    def string(value: str, encoding="ascii") -> int:
        nonlocal cursor
        raw = (value+"\0").encode(encoding)
        address = state_va+cursor
        state[cursor:cursor+len(raw)] = raw
        cursor += len(raw)
        if cursor > 0x1000:
            raise RecoveryError("安装兼容字符串超出状态页")
        return address

    api_names = {name:string(name) for name in [
        "VirtualProtect", "FlushInstructionCache", "GetModuleFileName"+suffix,
        "LoadLibraryA", "RegOpenKeyEx"+suffix, "RegQueryValueEx"+suffix, "RegCloseKey",
    ]}
    adv_name = string("advapi32.dll")
    encoding = "utf-16le" if wide else "ascii"
    values = [(value, string(value,encoding), False) for value in spec.directory_values]
    values += [(value, string(value,encoding), True) for value in spec.setup_values]
    full = string("full",encoding)

    def guards(address: int, data: bytes, failure: str) -> list[str]:
        result = []
        for offset,byte in enumerate(data):
            result += [f"cmp byte ptr [{address+offset}], {byte}", f"jne {failure}"]
        return result

    asm = ["pushfd", "pushad", "mov eax, fs:[0x30]", "mov eax,[eax+0xc]",
           "lea edi,[eax+0x14]", "mov esi,[edi]", "find_kernel:", "cmp esi,edi",
           "je entry_done", "cmp word ptr [esi+0x24],24", "jne next_module",
           "mov edx,[esi+0x28]"]
    for offset,word in enumerate(("ke","rn","el","32",".d","ll")):
        asm += [f"mov eax,[edx+{offset*4}]", "or eax,0x200020",
                f"cmp eax,{int.from_bytes(word.encode('utf-16le'),'little')}", "jne next_module"]
    asm += ["mov ebx,[esi+0x10]",f"mov [{kernel_base}],ebx", "jmp exports",
            "next_module:","mov esi,[esi]","jmp find_kernel","exports:",
            "mov eax,[ebx+0x3c]","mov ebp,[ebx+eax+0x78]","add ebp,ebx",
            "mov ecx,[ebp+0x18]","mov esi,[ebp+0x20]","add esi,ebx","find_gp:",
            "dec ecx","js entry_done","mov edi,[esi+ecx*4]","add edi,ebx"]
    for offset,word in ((0,b"GetP"),(4,b"rocA"),(8,b"ddre")):
        asm += [f"cmp dword ptr [edi+{offset}],{int.from_bytes(word,'little')}","jne find_gp"]
    asm += ["cmp word ptr [edi+12],0x7373","jne find_gp","cmp byte ptr [edi+14],0",
            "jne find_gp","mov eax,[ebp+0x24]","add eax,ebx","movzx eax,word ptr [eax+ecx*2]",
            "mov edx,[ebp+0x1c]","add edx,ebx","mov eax,[edx+eax*4]","add eax,ebx",
            "cmp eax,ebp","jb gp_ready","mov edx,[ebx+0x3c]","mov edx,[ebx+edx+0x7c]",
            "add edx,ebp","cmp eax,edx","jb entry_done","gp_ready:",f"mov [{gp}],eax"]
    for name,destination in (("VirtualProtect",vp),("FlushInstructionCache",flush),
                             ("GetModuleFileName"+suffix,module_path),("LoadLibraryA",load_library)):
        asm += [f"push {api_names[name]}","push ebx",f"call dword ptr [{gp}]",
                "test eax,eax","jz entry_done",f"mov [{destination}],eax"]
    asm += ["push 32768",f"push {directory}","push 0",f"call dword ptr [{module_path}]",
            "test eax,eax","jz entry_done","cmp eax,32768","jae entry_done",
            "mov ecx,eax",f"mov esi,{directory}","strip_name:","dec ecx","js entry_done"]
    asm += (["cmp word ptr [esi+ecx*2],92"] if wide else ["cmp byte ptr [esi+ecx],92"])
    asm += ["jne strip_name","cmp ecx,2","jne directory_ready","inc ecx","directory_ready:"]
    asm += (["mov word ptr [esi+ecx*2],0"] if wide else ["mov byte ptr [esi+ecx],0"])
    asm += ["inc ecx"] + (["shl ecx,1"] if wide else [])
    asm += [f"mov [{length}],ecx",f"push {adv_name}",f"call dword ptr [{load_library}]",
            "test eax,eax","jz entry_done","mov ebx,eax"]
    for index,(name,label) in enumerate((("RegOpenKeyEx"+suffix,"open_hook"),
                                        ("RegQueryValueEx"+suffix,"query_hook"),("RegCloseKey","close_hook"))):
        asm += [f"push {api_names[name]}","push ebx",f"call dword ptr [{gp}]",
                "test eax,eax","jz entry_done","cmp word ptr [eax],0x25ff",f"je thunk_{index}",
                "cmp dword ptr [eax],0x8b55ff8b","jne entry_done",
                "cmp word ptr [eax+4],0x5dec","jne entry_done","add eax,6",
                "cmp word ptr [eax],0x25ff","jne entry_done",f"thunk_{index}:",
                "mov edi,[eax+2]","mov eax,[edi]",f"mov [{originals[index]}],eax",
                f"push {old_protect}","push 4","push 4","push edi",f"call dword ptr [{vp}]",
                "test eax,eax","jz entry_done",f"lea eax,[{label}]","xchg [edi],eax",
                f"push {scratch}",f"push dword ptr [{old_protect}]","push 4","push edi",f"call dword ptr [{vp}]"]
    asm += ["entry_done:","popad","popfd",f"jmp {original_entry_va}"]

    prologue = ["push ebp","mov ebp,esp","push ebx","push esi","push edi"]
    epilogue = ["pop edi","pop esi","pop ebx","mov esp,ebp","pop ebp"]
    asm += ["open_hook:",*prologue,"mov eax,[ebp+4]"]
    for i,(ret,guard) in enumerate(spec.open_calls):
        asm += [f"cmp eax,{profile.image_base+ret}",f"je open_caller_{i}"]
    asm += ["jmp open_forward"]
    for i,(ret,guard) in enumerate(spec.open_calls):
        asm += [f"open_caller_{i}:"] + guards(profile.image_base+ret-len(guard),guard,"open_invalid")
        asm += ["jmp open_install"]
    asm += ["open_install:","cmp dword ptr [ebp+8],0x80000002","jne open_forward",
            "cmp dword ptr [ebp+24],0","je open_bad_parameter","call patch_language",
            "test eax,eax","jnz open_return","mov edi,[ebp+24]",f"mov dword ptr [edi],{fake}",
            "xor eax,eax","jmp open_return","open_invalid:","mov eax,13","jmp open_return",
            "open_bad_parameter:","mov eax,87","open_return:",*epilogue,"ret 20",
            "open_forward:",*epilogue,f"jmp dword ptr [{originals[0]}]"]
    asm += ["query_hook:",*prologue,f"cmp dword ptr [ebp+8],{fake}","jne query_forward",
            "mov eax,[ebp+4]"]
    for i,(ret,guard) in enumerate(spec.query_calls):
        asm += [f"cmp eax,{profile.image_base+ret}",f"je query_caller_{i}"]
    asm += ["mov eax,6","jmp query_return"]
    for i,(ret,guard) in enumerate(spec.query_calls):
        asm += [f"query_caller_{i}:"]+guards(profile.image_base+ret-len(guard),guard,"query_invalid")
        asm += ["jmp query_values"]
    asm += ["query_values:","cmp dword ptr [ebp+12],0","je query_bad_parameter"]
    for i,(name,address,is_setup) in enumerate(values):
        asm += ["mov esi,[ebp+12]",f"mov edi,{address}",f"mov ecx,{len((name+chr(0)).encode(encoding))}",
                "cld","repe cmpsb",f"jne next_value_{i}"]
        asm += ([f"mov esi,{full}",f"mov ecx,{5*unit}"] if is_setup else
                [f"mov esi,{directory}",f"mov ecx,[{length}]"])
        asm += ["jmp query_value",f"next_value_{i}:"]
    asm += ["mov eax,2","jmp query_return","query_value:","mov edi,[ebp+28]",
            "test edi,edi","jz query_bad_parameter","mov edx,[edi]","mov [edi],ecx",
            "mov edi,[ebp+20]","test edi,edi","jz query_data","mov dword ptr [edi],1",
            "query_data:","mov edi,[ebp+24]","test edi,edi","jz query_success",
            "cmp edx,ecx","jb query_more_data","cld","rep movsb","query_success:",
            "xor eax,eax","jmp query_return","query_more_data:","mov eax,234","jmp query_return",
            "query_bad_parameter:","mov eax,87","jmp query_return","query_invalid:","mov eax,13",
            "query_return:",*epilogue,"ret 24","query_forward:",*epilogue,f"jmp dword ptr [{originals[1]}]",
            "close_hook:",f"cmp dword ptr [esp+4],{fake}","jne close_forward","xor eax,eax","ret 4",
            "close_forward:",f"jmp dword ptr [{originals[2]}]"]
    asm += ["patch_language:",f"cmp dword ptr [{patched}],1","je patches_done"]
    for rva,before,_after in profile.region_patch_sites:
        asm += guards(profile.image_base+rva,before,"patches_invalid")
    for rva,before,after in profile.region_patch_sites:
        address = profile.image_base+rva
        asm += [f"push {old_protect}","push 0x40",f"push {len(before)}",f"push {address}",
                f"call dword ptr [{vp}]","test eax,eax","jz patches_invalid"]
        asm += [f"mov byte ptr [{address+i}],{b}" for i,b in enumerate(after)]
        asm += [f"push {len(after)}",f"push {address}","push -1",f"call dword ptr [{flush}]",
                f"push {scratch}",f"push dword ptr [{old_protect}]",f"push {len(before)}",f"push {address}",
                f"call dword ptr [{vp}]","test eax,eax","jz patches_invalid"]
    asm += [f"mov dword ptr [{patched}],1","patches_done:","xor eax,eax","ret",
            "patches_invalid:","mov eax,13","ret"]
    try:
        code,_ = Ks(KS_ARCH_X86,KS_MODE_32).asm(";\n".join(asm),code_va)
    except KsError as error:
        raise RecoveryError(f"安装兼容 helper 汇编失败：{error}") from error
    if len(code)>0x1000:
        raise RecoveryError("安装兼容 helper 超出代码页")
    return bytes(code),bytes(state),{
        "startup_registry":True,"registry_wide":wide,"directory_source":"executable_directory",
        "registry_values":list(spec.directory_values),"setup_values":list(spec.setup_values),
        "host_registry_writes":False,"polling_worker":False,
        "region_patch_sites":[{"rva":hex(rva),"expected":a.hex(),"replacement":b.hex()}
                              for rva,a,b in profile.region_patch_sites],
    }
