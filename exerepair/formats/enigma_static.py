"""Bounded instruction interpretation for protected PE startup code.

Only reached instructions are interpreted. Unknown inputs remain unknown and
cannot select a branch, supply a buffer extent, or identify configuration data.
"""

from __future__ import annotations

from dataclasses import dataclass
import struct

from .enigma import EnigmaFormatError, PEImage
from .enigma_common import fix_branches, lz_decompress
from .enigma_unpack import _read_rva


def decoder(bitness: int):
    try:
        import capstone
    except ImportError as error:
        raise EnigmaFormatError(
            "Instruction analysis requires the analysis extra: pip install exerepair[analysis]"
        ) from error
    result = capstone.Cs(
        capstone.CS_ARCH_X86,
        capstone.CS_MODE_64 if bitness == 64 else capstone.CS_MODE_32,
    )
    result.detail = True
    return result


def required(value: int | None, description: str) -> int:
    if value is None:
        raise EnigmaFormatError(f"Unknown startup input: {description}")
    return value


class Memory:
    def __init__(self) -> None:
        self.regions: list[tuple[int, bytes, int]] = []
        self.overlay: dict[int, int | None] = {}
        self.version = 0

    def map(self, address: int, data: bytes, size: int | None = None) -> None:
        extent = len(data) if size is None else size
        if address < 0 or extent < len(data):
            raise EnigmaFormatError("Invalid analysis memory region")
        self.regions.append((address, bytes(data), extent))

    def read(self, address: int | None, size: int) -> int | None:
        if address is None or size < 0:
            return None
        value = 0
        for index in range(size):
            at = address + index
            if at in self.overlay:
                byte = self.overlay[at]
            else:
                byte = None
                for start, data, extent in reversed(self.regions):
                    if start <= at < start + extent:
                        offset = at - start
                        byte = data[offset] if offset < len(data) else 0
                        break
            if byte is None:
                return None
            value |= byte << (index * 8)
        return value

    def bytes(self, address: int, size: int) -> bytes:
        if not 0 <= size <= 0x10000000:
            raise EnigmaFormatError("Analysis buffer extent exceeds the input limit")
        result = bytearray(size)
        for index in range(size):
            result[index] = required(self.read(address + index, 1), "buffer byte")
        return bytes(result)

    def write(self, address: int, size: int, value: int | None) -> None:
        for index in range(size):
            byte = None if value is None else (value >> (index * 8)) & 255
            if self.read(address + index, 1) != byte:
                self.version += 1
            self.overlay[address + index] = byte

    def patch(self, address: int, data: bytes) -> None:
        self.map(address, data)
        for at in range(address, address + len(data)):
            self.overlay.pop(at, None)
        self.version += 1


_ALIASES = {}
for _family in (
    ("rax", "eax", "ax", "al", "ah"),
    ("rcx", "ecx", "cx", "cl", "ch"),
    ("rdx", "edx", "dx", "dl", "dh"),
    ("rbx", "ebx", "bx", "bl", "bh"),
    ("rsp", "esp", "sp", "spl"),
    ("rbp", "ebp", "bp", "bpl"),
    ("rsi", "esi", "si", "sil"),
    ("rdi", "edi", "di", "dil"),
):
    for _index, _name in enumerate(_family):
        _ALIASES[_name] = (
            _family[0],
            (64, 32, 16, 8, 8)[_index],
            8 if _index == 4 else 0,
        )
for _number in range(8, 16):
    for _suffix, _bits in (("", 64), ("d", 32), ("w", 16), ("b", 8)):
        _ALIASES[f"r{_number}{_suffix}"] = (f"r{_number}", _bits, 0)


class StartupMachine:
    def __init__(self, image: bytes, pe: PEImage) -> None:
        self.pe = pe
        self.width = pe.bitness // 8
        self.mask = (1 << pe.bitness) - 1
        self.code = decoder(pe.bitness)
        self.memory = Memory()
        self.memory.map(pe.image_base, image[: pe.size_of_headers])
        for section in pe.sections:
            self.memory.map(
                pe.image_base + section.virtual_address,
                image[section.raw_offset : section.raw_offset + section.raw_size],
                max(section.virtual_size, section.raw_size),
            )
        self.registers = dict.fromkeys({value[0] for value in _ALIASES.values()}, 0)
        self.known = dict.fromkeys(self.registers, 0)
        self.set_reg("rsp", 0x200100000 if pe.bitness == 64 else 0x20000000)
        self.flags: dict[str, bool | None] = dict.fromkeys(("z", "s", "c", "o", "p"))
        self.pc = pe.image_base + pe.entry_rva

    def reg(self, name: str) -> int | None:
        if name in ("eip", "rip"):
            return self.pc
        root, bits, shift = _ALIASES.get(name, (name, self.pe.bitness, 0))
        mask = ((1 << min(bits, self.pe.bitness)) - 1) << shift
        if self.known.get(root, 0) & mask != mask:
            return None
        return (self.registers[root] & mask) >> shift

    def set_reg(self, name: str, value: int | None) -> None:
        root, bits, shift = _ALIASES.get(name, (name, self.pe.bitness, 0))
        mask = (((1 << bits) - 1) << shift) & self.mask
        written = mask if bits < 32 else self.mask
        known = self.known.get(root, 0) & ~written
        previous = self.registers.get(root, 0) & ~written
        if value is not None:
            previous |= (value << shift) & mask
            known |= mask
        # A 32-bit destination clears the high half even when its low bits are unknown.
        if bits == 32 and self.pe.bitness == 64:
            known |= self.mask ^ 0xFFFFFFFF
        self.registers[root] = previous
        self.known[root] = known

    def instruction(self, address: int | None = None):
        at = self.pc if address is None else address
        data = bytearray()
        for offset in range(15):
            byte = self.memory.read(at + offset, 1)
            if byte is None:
                break
            data.append(byte)
        result = next(iter(self.code.disasm(bytes(data), at, count=1)), None)
        if result is None:
            raise EnigmaFormatError(f"Invalid startup instruction at 0x{at:x}")
        return result

    def address(self, instruction, operand) -> int | None:
        memory = operand.mem
        if memory.segment and instruction.reg_name(memory.segment) in ("fs", "gs"):
            return None
        base = 0
        if memory.base:
            name = instruction.reg_name(memory.base)
            base = (
                instruction.address + instruction.size
                if name in ("eip", "rip")
                else self.reg(name)
            )
        index = self.reg(instruction.reg_name(memory.index)) if memory.index else 0
        if base is None or index is None:
            return None
        return (base + index * memory.scale + memory.disp) & self.mask

    def value(self, instruction, operand) -> int | None:
        if operand.type == 1:
            return self.reg(instruction.reg_name(operand.reg))
        if operand.type == 2:
            return operand.imm & ((1 << (operand.size * 8)) - 1)
        if operand.type == 3:
            return self.memory.read(self.address(instruction, operand), operand.size)
        raise EnigmaFormatError("Unsupported startup operand")

    def store(self, instruction, operand, value: int | None) -> None:
        if operand.type == 1:
            self.set_reg(instruction.reg_name(operand.reg), value)
        elif operand.type == 3:
            self.memory.write(
                required(self.address(instruction, operand), "write address"),
                operand.size,
                value,
            )
        else:
            raise EnigmaFormatError("Invalid startup destination")

    def push(self, value: int | None, size: int | None = None) -> None:
        size = self.width if size is None else size
        pointer = required(self.reg("rsp"), "stack pointer") - size
        self.set_reg("rsp", pointer)
        self.memory.write(pointer, size, value)

    def pop(self, size: int | None = None) -> int | None:
        size = self.width if size is None else size
        pointer = required(self.reg("rsp"), "stack pointer")
        value = self.memory.read(pointer, size)
        self.set_reg("rsp", pointer + size)
        return value

    def arithmetic_flags(self, operation: str, left, right, result, bits: int) -> None:
        if result is None or left is None or right is None:
            self.flags = dict.fromkeys(self.flags)
            return
        mask = (1 << bits) - 1
        sign = 1 << (bits - 1)
        value = result & mask
        self.flags.update(
            z=value == 0, s=bool(value & sign), p=(value & 255).bit_count() % 2 == 0
        )
        if operation in ("add", "adc", "inc"):
            self.flags.update(
                c=result > mask, o=bool((~(left ^ right) & (left ^ value)) & sign)
            )
        elif operation in ("sub", "sbb", "cmp", "dec", "neg"):
            self.flags.update(
                c=left < right, o=bool(((left ^ right) & (left ^ value)) & sign)
            )
        else:
            self.flags.update(c=False, o=False)

    def condition(self, suffix: str) -> bool | None:
        flags = self.flags
        aliases = {
            "e": "z",
            "ne": "nz",
            "b": "c",
            "ae": "nc",
            "nb": "nc",
            "na": "be",
            "nbe": "a",
            "nge": "l",
            "nl": "ge",
            "ng": "le",
            "nle": "g",
            "pe": "p",
            "po": "np",
        }
        suffix = aliases.get(suffix, suffix)
        names = {
            "z": ("z",),
            "nz": ("z",),
            "c": ("c",),
            "nc": ("c",),
            "s": ("s",),
            "ns": ("s",),
            "o": ("o",),
            "no": ("o",),
            "p": ("p",),
            "np": ("p",),
            "a": ("c", "z"),
            "be": ("c", "z"),
            "g": ("s", "o", "z"),
            "le": ("s", "o", "z"),
            "l": ("s", "o"),
            "ge": ("s", "o"),
        }
        if suffix not in names or any(flags[key] is None for key in names[suffix]):
            return None
        if suffix.startswith("n"):
            return not flags[suffix[1:]]
        if suffix in flags:
            return flags[suffix]
        return {
            "a": not flags["c"] and not flags["z"],
            "be": flags["c"] or flags["z"],
            "g": not flags["z"] and flags["s"] == flags["o"],
            "le": flags["z"] or flags["s"] != flags["o"],
            "l": flags["s"] != flags["o"],
            "ge": flags["s"] == flags["o"],
        }[suffix]

    def step(self, instruction) -> None:
        name = instruction.mnemonic
        operands = instruction.operands
        following = instruction.address + instruction.size
        self.pc = following
        values = (
            [self.value(instruction, operand) for operand in operands]
            if name != "lea"
            else []
        )
        if name in ("nop", "endbr32", "endbr64", "cld"):
            return
        if name == "stmxcsr":
            self.store(instruction, operands[0], None)
            return
        if name in ("mov", "movabs", "movzx", "movsx", "movsxd"):
            value = values[1]
            if value is not None and name in ("movsx", "movsxd"):
                bits = operands[1].size * 8
                value = (value ^ (1 << (bits - 1))) - (1 << (bits - 1))
            self.store(instruction, operands[0], value)
        elif name == "lea":
            self.store(instruction, operands[0], self.address(instruction, operands[1]))
        elif name == "push":
            self.push(values[0])
        elif name == "pop":
            self.store(instruction, operands[0], self.pop())
        elif name in ("pushal", "pushad"):
            saved = self.reg("esp")
            for register in ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"):
                self.push(saved if register == "esp" else self.reg(register), 4)
        elif name in ("popal", "popad"):
            for register in ("edi", "esi", "ebp", "esp", "ebx", "edx", "ecx", "eax"):
                value = self.pop(4)
                if register != "esp":
                    self.set_reg(register, value)
        elif name in ("pushfd", "pushfq", "pushf"):
            self.push(None)
        elif name in ("popfd", "popfq", "popf"):
            self.pop()
            self.flags = dict.fromkeys(self.flags)
        elif name == "leave":
            self.set_reg("rsp", self.reg("rbp"))
            self.set_reg("rbp", self.pop())
        elif name == "xchg":
            self.store(instruction, operands[0], values[1])
            self.store(instruction, operands[1], values[0])
        elif name in ("jmp", "call", "ret", "retf"):
            if name.startswith("ret"):
                self.pc = required(self.pop(), "return address")
                if operands:
                    self.set_reg(
                        "rsp", required(self.reg("rsp"), "stack pointer") + values[0]
                    )
            else:
                if name == "call":
                    self.push(following)
                self.pc = required(values[0], "branch target")
        elif name.startswith("j"):
            if name in ("jecxz", "jrcxz", "jcxz"):
                condition = (
                    required(
                        self.reg({"jecxz": "ecx", "jrcxz": "rcx", "jcxz": "cx"}[name]),
                        "branch counter",
                    )
                    == 0
                )
            else:
                condition = self.condition(name[1:])
                if condition is None:
                    raise EnigmaFormatError(
                        "Startup branch depends on an unknown input"
                    )
            if condition:
                self.pc = required(values[0], "branch target")
        elif name.startswith("set") or name.startswith("cmov"):
            condition = self.condition(name[3:] if name.startswith("set") else name[4:])
            if name.startswith("set"):
                self.store(
                    instruction,
                    operands[0],
                    None if condition is None else int(condition),
                )
            else:
                self.store(
                    instruction,
                    operands[0],
                    values[1]
                    if condition
                    else values[0]
                    if condition is False
                    else None,
                )
        elif name in (
            "add",
            "sub",
            "adc",
            "sbb",
            "xor",
            "or",
            "and",
            "cmp",
            "test",
            "inc",
            "dec",
            "neg",
            "not",
            "shl",
            "sal",
            "shr",
            "sar",
            "rol",
            "ror",
            "imul",
        ):
            left = values[0]
            right = values[1] if len(values) > 1 else 1
            if name == "imul" and len(values) == 3:
                left, right = values[1:]
            bits = operands[0].size * 8
            mask = (1 << bits) - 1
            result = None
            same = (
                len(operands) > 1
                and operands[0].type == operands[1].type == 1
                and operands[0].reg == operands[1].reg
            )
            old_flags = self.flags.copy()
            flag_right = right
            if same and name in ("xor", "sub", "cmp"):
                left = right = result = 0
                flag_right = 0
            elif name in ("and", "test") and (left == 0 or right == 0):
                left = right = result = 0
            elif left is not None and right is not None:
                if name in ("adc", "sbb"):
                    carry = self.flags["c"]
                    if carry is None:
                        self.store(instruction, operands[0], None)
                        self.flags = dict.fromkeys(self.flags)
                        return
                    right += carry
                if name in ("add", "adc", "inc"):
                    result = left + right
                elif name in ("sub", "sbb", "cmp", "dec"):
                    result = left - right
                elif name in ("and", "test"):
                    result = left & right
                elif name == "or":
                    result = left | right
                elif name == "xor":
                    result = left ^ right
                elif name == "not":
                    result = ~left
                elif name == "neg":
                    left, right = 0, left
                    result = -right
                elif name == "imul":
                    result = left * right
                else:
                    shift = right & (63 if bits == 64 else 31)
                    if name in ("shl", "sal"):
                        result = left << shift
                    elif name == "shr":
                        result = left >> shift
                    elif name == "sar":
                        signed = (left ^ (1 << (bits - 1))) - (1 << (bits - 1))
                        result = signed >> shift
                    else:
                        shift %= bits
                        result = (
                            ((left << shift) | (left >> (bits - shift)))
                            if name == "rol"
                            else ((left >> shift) | (left << (bits - shift)))
                        )
            if name not in ("cmp", "test"):
                self.store(
                    instruction, operands[0], None if result is None else result & mask
                )
            if name != "not":
                carry = self.flags["c"]
                self.arithmetic_flags(name, left, right, result, bits)
                if name in ("adc", "sbb") and result is not None:
                    sign = 1 << (bits - 1)
                    signs = ~(left ^ flag_right) if name == "adc" else left ^ flag_right
                    self.flags["o"] = bool(signs & (left ^ result) & sign)
                if name in ("inc", "dec"):
                    self.flags["c"] = carry
                if name in ("shl", "sal", "shr", "sar", "rol", "ror"):
                    shift = (
                        None if right is None else right & (63 if bits == 64 else 31)
                    )
                    if name in ("rol", "ror") and shift is not None:
                        shift %= bits
                    if shift == 0:
                        self.flags = old_flags
                    elif result is None or shift is None:
                        self.flags = dict.fromkeys(self.flags)
                    elif name in ("rol", "ror"):
                        self.flags = old_flags
                        self.flags["c"] = bool(
                            result & (1 if name == "rol" else 1 << (bits - 1))
                        )
                        self.flags["o"] = (
                            bool(
                                ((result >> (bits - 1)) & 1)
                                ^ (
                                    self.flags["c"]
                                    if name == "rol"
                                    else (result >> (bits - 2)) & 1
                                )
                            )
                            if shift == 1
                            else None
                        )
                    else:
                        self.flags["c"] = (
                            bool(
                                (
                                    left
                                    >> (
                                        bits - shift
                                        if name in ("shl", "sal")
                                        else shift - 1
                                    )
                                )
                                & 1
                            )
                            if shift <= bits
                            else None
                        )
                        self.flags["o"] = (
                            bool(((result >> (bits - 1)) & 1) ^ self.flags["c"])
                            if shift == 1 and name in ("shl", "sal")
                            else bool(left >> (bits - 1))
                            if shift == 1 and name == "shr"
                            else False
                            if shift == 1
                            else None
                        )
                if name == "imul":
                    self.flags = dict.fromkeys(self.flags)
        elif name in ("clc", "stc", "cmc"):
            self.flags["c"] = (
                False
                if name == "clc"
                else True
                if name == "stc"
                else None
                if self.flags["c"] is None
                else not self.flags["c"]
            )
        else:
            raise EnigmaFormatError(
                f"Unsupported startup instruction: {name} at 0x{instruction.address:x}"
            )


@dataclass(frozen=True, slots=True)
class EntryContext:
    metadata_rva: int
    loader: bytes | None


def _xor_loop(machine: StartupMachine, instruction) -> tuple[int, bytes, int] | None:
    operands = instruction.operands
    if instruction.mnemonic != "xor" or len(operands) != 2 or operands[0].type != 3:
        return None
    memory = operands[0].mem
    width = operands[0].size
    if width not in (1, 4) or memory.index or memory.disp or not memory.base:
        raise EnigmaFormatError("Unsupported counted startup decoder")
    advance = machine.instruction(instruction.address + instruction.size)
    decrement = machine.instruction(advance.address + advance.size)
    branch = machine.instruction(decrement.address + decrement.size)
    pointer = instruction.reg_name(memory.base)
    if (
        advance.mnemonic not in ("inc", "add")
        or not advance.operands
        or advance.operands[0].type != 1
        or advance.reg_name(advance.operands[0].reg) != pointer
        or (
            width != 1
            if advance.mnemonic == "inc"
            else machine.value(advance, advance.operands[1]) != width
        )
        or decrement.mnemonic not in ("dec", "sub")
        or decrement.operands[0].type != 1
        or (
            decrement.mnemonic == "sub"
            and machine.value(decrement, decrement.operands[1]) != 1
        )
        or branch.mnemonic != "jne"
        or machine.value(branch, branch.operands[0]) != instruction.address
    ):
        raise EnigmaFormatError(
            "Startup decoder is not an independent counted XOR loop"
        )
    counter = decrement.reg_name(decrement.operands[0].reg)
    if _ALIASES[pointer][0] == _ALIASES[counter][0]:
        raise EnigmaFormatError("Startup decoder aliases its pointer and counter")
    if operands[1].type == 1 and _ALIASES.get(
        instruction.reg_name(operands[1].reg), (None,)
    )[0] in (_ALIASES[pointer][0], _ALIASES[counter][0]):
        raise EnigmaFormatError("Startup decoder changes its key")
    address = required(machine.address(instruction, operands[0]), "decoder address")
    count = required(machine.reg(counter), "decoder count")
    key = required(machine.value(instruction, operands[1]), "decoder key")
    length = count * width
    if not 0 < length <= machine.pe.size_of_image:
        raise EnigmaFormatError("Startup decoder range is outside the image")
    cipher = machine.memory.bytes(address, length)
    plain = bytes(
        value ^ ((key >> ((index % width) * 8)) & 255)
        for index, value in enumerate(cipher)
    )
    machine.memory.patch(address, plain)
    machine.set_reg(pointer, address + length)
    machine.set_reg(counter, 1)
    machine.step(decrement)
    machine.pc = branch.address + branch.size
    return address, plain, width


def analyze_entry(image: bytes, pe: PEImage | None = None) -> EntryContext:
    from .pe_rebuild import imported_names

    pe = pe or PEImage.parse(image)
    machine = StartupMachine(image, pe)
    imports = imported_names(image, pe)
    packed = None
    loader = None
    loader_entry = None
    visited = set()
    layers = 0
    for _ in range(1_000_000):
        if machine.pc == loader_entry:
            metadata = (
                machine.reg("r8")
                if pe.bitness == 64
                else machine.memory.read(required(machine.reg("rsp"), "stack") + 8, 4)
            )
            return EntryContext(required(metadata, "configuration argument"), loader)
        state = (
            machine.pc,
            tuple(machine.registers.items()),
            tuple(machine.known.items()),
            tuple(machine.flags.items()),
            machine.memory.version,
        )
        if state in visited:
            raise EnigmaFormatError("Startup analysis reached a cycle")
        visited.add(state)
        instruction = machine.instruction()
        if (
            instruction.mnemonic == "ret"
            and loader is None
            and packed is None
            and layers == 0
        ):
            metadata = (
                machine.reg("r8")
                if pe.bitness == 64
                else machine.memory.read(required(machine.reg("rsp"), "stack"), 4)
            )
            metadata = required(metadata, "configuration argument")
            _read_rva(image, pe, metadata, 28)
            return EntryContext(metadata, None)
        decoded = _xor_loop(machine, instruction)
        if decoded is not None:
            if decoded[2] == 4:
                if packed is not None:
                    raise EnigmaFormatError("Multiple embedded runtime candidates")
                packed = decoded[:2]
            else:
                layers += 1
            visited.clear()
            continue
        if instruction.mnemonic == "call":
            if packed is not None and loader is None:
                pointer = required(machine.reg("rsp"), "stack")
                source = (
                    machine.reg("rcx")
                    if pe.bitness == 64
                    else machine.memory.read(pointer + 4, 4)
                )
                destination = (
                    machine.reg("rdx")
                    if pe.bitness == 64
                    else machine.memory.read(pointer, 4)
                )
                length = (
                    machine.reg("rax")
                    if pe.bitness == 64
                    else machine.memory.read(pointer + 8, 4)
                )
                address, stream = packed
                if (
                    source == address
                    and destination is not None
                    and length is not None
                    and len(stream) <= length < len(stream) + 4
                ):
                    rva = destination - pe.image_base
                    section = pe.section_for_rva(rva)
                    if section.virtual_address != rva:
                        raise EnigmaFormatError(
                            "Runtime destination is not a section start"
                        )
                    stream += _read_rva(
                        image,
                        pe,
                        address - pe.image_base + len(stream),
                        length - len(stream),
                    )
                    loader = fix_branches(
                        lz_decompress(stream, section.virtual_size, strict=False)
                    )
                    runtime = PEImage.parse(loader)
                    if runtime.bitness != pe.bitness:
                        raise EnigmaFormatError(
                            "Runtime architecture differs from the input"
                        )
                    loader_entry = destination + runtime.entry_rva
                    machine.memory.patch(destination, loader)
                    if pe.bitness == 32:
                        machine.set_reg("rsp", pointer + 12)
                    machine.set_reg("rax", None)
                    machine.pc = instruction.address + instruction.size
                    visited.clear()
                    continue
            operand = instruction.operands[0]
            if operand.type == 3:
                slot = machine.address(instruction, operand)
                name = imports.get(slot)
                if name not in ("LoadLibraryA", "GetModuleHandleA", "GetProcAddress"):
                    raise EnigmaFormatError("Unsupported startup API call")
                machine.set_reg("rax", 0x700000000 if pe.bitness == 64 else 0x70000000)
                if pe.bitness == 32:
                    machine.set_reg(
                        "rsp",
                        required(machine.reg("rsp"), "stack")
                        + (8 if name == "GetProcAddress" else 4),
                    )
                machine.flags = dict.fromkeys(machine.flags)
                machine.pc = instruction.address + instruction.size
                continue
        machine.step(instruction)
    raise EnigmaFormatError("Startup analysis exceeded its instruction budget")


def extract_runtime(image: bytes) -> bytes:
    pe = PEImage.parse(image)
    try:
        loader = analyze_entry(image, pe).loader
    except EnigmaFormatError:
        if pe.bitness != 32:
            raise
        loader = None
    if loader is None:
        if pe.bitness == 32:
            from .enigma import decode_enigma_bootstrap, extract_enigma_engine

            loader = extract_enigma_engine(
                image, pe, decode_enigma_bootstrap(image, pe)
            )[2]
        else:
            raise EnigmaFormatError("Input contains no embedded runtime")
    nt = struct.unpack_from("<I", loader, 0x3C)[0]
    if not struct.unpack_from("<H", loader, nt + 22)[0] & 0x2000:
        raise EnigmaFormatError("Embedded runtime is not a DLL")
    return loader
