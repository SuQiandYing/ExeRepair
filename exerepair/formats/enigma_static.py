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
        self.on_patch = None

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
        if self.on_patch is not None:
            self.on_patch(address, len(data))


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


class _StartupImage:
    def __init__(self, memory: Memory) -> None:
        self.memory = memory

    def bytes(self, address: int, size: int) -> bytes | None:
        value = self.memory.read(address, size)
        return None if value is None else value.to_bytes(size, "little")


class StartupMachine:
    def __init__(self, image: bytes, pe: PEImage) -> None:
        from .enigma_cpu import CPU
        from .enigma_expr import Expressions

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
        self.cpu = CPU(
            _StartupImage(self.memory),
            Expressions(pe.bitness),
            stack=0x200100000 if pe.bitness == 64 else 0x20000000,
        )
        self.state = self.cpu.initial(pe.image_base + pe.entry_rva)
        self.flags = dict.fromkeys(("z", "s", "c", "o", "p", "a", "d"))
        self.calls: list[tuple[int, int]] = []
        self.memory.on_patch = self._invalidate

    @property
    def pc(self) -> int:
        return self.state.pc

    @pc.setter
    def pc(self, value: int) -> None:
        self.state.pc = value

    @property
    def registers(self) -> dict[str, int]:
        from .enigma_cpu import REGISTERS

        return {
            name: value.facts.bits
            for name, value in zip(REGISTERS, self.state.registers)
        }

    @property
    def known(self) -> dict[str, int]:
        from .enigma_cpu import REGISTERS

        return {
            name: value.facts.known
            for name, value in zip(REGISTERS, self.state.registers)
        }

    def _invalidate(self, address: int, size: int) -> None:
        self.state.memory = {
            at: value
            for at, value in self.state.memory.items()
            if not address <= at < address + size
        }
        self.state.words = {
            (at, width): value
            for (at, width), value in self.state.words.items()
            if not at < address + size or not address < at + width
        }
        self.state.guest_memory.clear()
        self.state.guest_values.clear()
        self.state.epoch += 1

    def _sync_flags(self) -> None:
        from .enigma_cpu import FLAG_BITS, bit
        from .enigma_expr import Facts, Value

        for name, wanted in self.flags.items():
            if wanted == bit(self.state.flags.facts, name):
                continue
            offset = FLAG_BITS[name]
            mask = 1 << offset
            value = (
                self.cpu.constant(int(wanted), 1)
                if wanted is not None
                else self.cpu.extract(self.cpu.unknown(), 0, 1)
            )
            before = self.state.flags
            expression = self.cpu.expressions.insert(before.expr, value.expr, offset, 1)
            self.state.flags = Value(
                expression,
                Facts(
                    (before.facts.bits & ~mask) | (value.facts.bits << offset),
                    (before.facts.known & ~mask) | (value.facts.known << offset),
                ),
            )

    def _publish(self) -> None:
        from .enigma_cpu import bit

        for at, value in self.state.memory.items():
            self.memory.write(at, 1, value.get(self.cpu.expressions))
        self.flags.update(
            {name: bit(self.state.flags.facts, name) for name in self.flags}
        )
        self.state.effects.clear()

    def reg(self, name: str) -> int | None:
        return self.cpu.reg(self.state, name).get(self.cpu.expressions)

    def set_reg(self, name: str, value: int | None) -> None:
        self.cpu.set_reg(
            self.state,
            name,
            self.cpu.constant(value) if value is not None else self.cpu.unknown(),
        )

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
        if operand.mem.segment and instruction.reg_name(operand.mem.segment) in (
            "fs",
            "gs",
        ):
            return None
        return self.cpu.address(self.state, instruction, operand).get(
            self.cpu.expressions
        )

    def value(self, instruction, operand) -> int | None:
        return self.cpu.operand(self.state, instruction, operand).get(
            self.cpu.expressions
        )

    def store(self, instruction, operand, value: int | None) -> None:
        self.cpu.store(
            self.state,
            instruction,
            operand,
            self.cpu.constant(value) if value is not None else self.cpu.unknown(),
        )
        self._publish()

    def push(self, value: int | None, size: int | None = None) -> None:
        self.cpu.push(
            self.state,
            self.cpu.constant(value) if value is not None else self.cpu.unknown(),
            size,
        )
        self._publish()

    def pop(self, size: int | None = None) -> int | None:
        value = self.cpu.pop(self.state, size)
        self._publish()
        return value.get(self.cpu.expressions)

    def arithmetic_flags(self, operation: str, left, right, result, bits: int) -> None:
        self._sync_flags()
        values = tuple(
            self.cpu.constant(value, bits) if value is not None else self.cpu.unknown()
            for value in (left, right, result)
        )
        self.cpu.flags(self.state, operation, *values, bits)
        self._publish()

    def condition(self, suffix: str) -> bool | None:
        self._sync_flags()
        result = self.cpu.condition(self.state, suffix).get(self.cpu.expressions)
        return None if result is None else bool(result)

    def step(self, instruction) -> None:
        from .enigma_cpu import Branch, Transfer

        self._sync_flags()
        event = self.cpu.step(self.state, instruction)
        if isinstance(event, Branch):
            raise EnigmaFormatError("Startup branch depends on an unknown input")
        if (
            isinstance(event, Transfer)
            and event.target.get(self.cpu.expressions) is None
        ):
            raise EnigmaFormatError("Startup branch target depends on an unknown input")
        if any(effect[0] == "store" for effect in self.state.effects):
            raise EnigmaFormatError("Startup write address depends on an unknown input")
        pointer = self.reg("rsp")
        if pointer is not None:
            self.calls = [(at, target) for at, target in self.calls if at >= pointer]
            if instruction.mnemonic == "call":
                self.calls.append((pointer, instruction.address + instruction.size))
        self._publish()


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
    from .enigma_cpu import Budget
    from .pe_rebuild import imported_names

    pe = pe or PEImage.parse(image)
    machine = StartupMachine(image, pe)
    imports = imported_names(image, pe)
    packed = None
    loader = None
    loader_entry = None
    visited = set()
    layers = 0
    budget = Budget()
    for _ in range(1_000_000):
        budget.check("startup interpretation")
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
            and not machine.calls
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
