"""Compile recovered guest graphs, resolve symbols and validate machine code."""

from __future__ import annotations

from dataclasses import dataclass
import struct

from .enigma import EnigmaFormatError
from .enigma_cpu import ARITHMETIC_FLAGS, REGISTERS
from .enigma_expr import Expressions
from .enigma_static import decoder
from .enigma_vm import Graph


@dataclass(frozen=True, slots=True)
class NativeProgram:
    code: bytes
    rva: int
    entries: dict[tuple[str, int], int]
    relocations: tuple[int, ...]
    assembly: str
    blocks: int


CONDITION_MASKS = {
    "c": 1,
    "nc": 1,
    "z": 64,
    "nz": 64,
    "s": 128,
    "ns": 128,
    "p": 4,
    "np": 4,
    "o": 2048,
    "no": 2048,
    "a": 65,
    "be": 65,
    "l": 0x880,
    "ge": 0x880,
    "le": 0x8C0,
    "g": 0x8C0,
}
CONDITION_CODES = {
    "c": "b",
    "nc": "ae",
    "z": "e",
    "nz": "ne",
    "s": "s",
    "ns": "ns",
    "p": "p",
    "np": "np",
    "o": "o",
    "no": "no",
    "a": "a",
    "be": "be",
    "l": "l",
    "ge": "ge",
    "le": "le",
    "g": "g",
}


class Demand:
    def __init__(self, expressions: Expressions) -> None:
        self.expressions = expressions
        self.cache: dict[tuple[int, int], int] = {}
        self.cells: dict[int, int] = {}

    def value(self, value: int, mask: int) -> int:
        expressions = self.expressions
        node = expressions.node(value)
        mask &= (1 << node.width) - 1
        key = value, mask
        if key in self.cache:
            return self.cache[key]
        if mask == 0:
            return expressions.const(0, node.width)
        if node.op == "const":
            result = expressions.const(node.args[0] & mask, node.width)
        elif node.op == "cell":
            self.cells[node.args[0]] = self.cells.get(node.args[0], 0) | mask
            result = value
        elif node.op in ("and", "or", "xor"):
            a, b = node.args
            literal = expressions.literal(b)
            if literal is None and node.op == "and":
                literal = expressions.literal(a)
                if literal is not None:
                    a, b = b, a
            if node.op == "and" and literal is not None:
                result = self.value(a, mask & literal)
            else:
                result = expressions.binary(
                    node.op, self.value(a, mask), self.value(b, mask), node.width
                )
        elif node.op == "extract":
            source, offset = node.args
            result = expressions.extract(
                self.value(source, mask << offset), offset, node.width
            )
        elif node.op in ("zero", "sign"):
            source = node.args[0]
            source_width = expressions.node(source).width
            needed = mask & ((1 << source_width) - 1)
            if node.op == "sign" and mask >> source_width:
                needed |= 1 << (source_width - 1)
            result = expressions.extend(
                self.value(source, needed), node.width, node.op == "sign"
            )
        elif node.op == "insert":
            old, new, offset, width = node.args
            field = ((1 << width) - 1) << offset
            old = self.value(old, mask & ~field)
            new = self.value(new, (mask >> offset) & ((1 << width) - 1))
            result = expressions.insert(old, new, offset, width)
        elif node.op == "concat":
            values = []
            shift = 0
            for source in node.args:
                values.append(self.value(source, mask >> shift))
                shift += expressions.node(source).width
            result = expressions.concat(tuple(values))
        elif node.op == "flags":
            op, a, b, prior, output, width = node.args
            written = ARITHMETIC_FLAGS
            if op in ("inc", "dec"):
                written &= ~1
            if op in ("rol", "ror"):
                written &= 0x801
            old_mask = mask & ~written
            if op in ("adc", "sbb"):
                old_mask |= 1
            if (
                op in ("shl", "sal", "shr", "sar", "rol", "ror")
                and expressions.literal(b) is None
            ):
                old_mask |= mask
            if mask & written:
                prior = self.value(prior, old_mask)
                operands = (
                    self.value(a, (1 << width) - 1),
                    self.value(b, (1 << width) - 1),
                )
                result = expressions.intern(
                    "flags", node.width, op, *operands, prior, output, width
                )
            else:
                result = self.value(prior, old_mask)
        elif node.op == "condition":
            suffix, flags = node.args
            result = expressions.intern(
                "condition", 1, suffix, self.value(flags, CONDITION_MASKS[suffix])
            )
        elif node.op == "guest":
            result = expressions.guest(self.value(node.args[0], mask))
        elif node.op in ("add", "sub", "mul", "neg"):
            # Low output bits depend only on equally low operand bits.
            needed = (1 << mask.bit_length()) - 1
            args = tuple(self.value(child, needed) for child in node.args)
            result = (
                expressions.unary(node.op, args[0], node.width)
                if len(args) == 1
                else expressions.binary(node.op, *args, node.width)
            )
        elif node.op in ("shl", "shr", "sar", "rol", "ror"):
            a, b = node.args
            count = expressions.literal(b)
            needed = (1 << node.width) - 1
            if count is not None:
                count &= 63 if node.width == 64 else 31
                if node.op == "shl":
                    needed = mask >> count
                elif node.op == "shr":
                    needed = mask << count
            result = expressions.binary(
                node.op,
                self.value(a, needed),
                self.value(b, 63 if node.width == 64 else 31),
                node.width,
            )
        elif node.op == "load":
            address, segment, epoch = node.args
            result = expressions.intern(
                "load",
                node.width,
                self.value(address, (1 << expressions.node(address).width) - 1),
                segment,
                epoch,
            )
        else:
            for child in expressions.children(value):
                self.value(child, (1 << expressions.node(child).width) - 1)
            result = value
        if mask != (1 << node.width) - 1 and expressions.node(result).op != "const":
            result = expressions.binary(
                "and", result, expressions.const(mask, node.width), node.width
            )
        self.cache[key] = result
        return result


def prepare(graph: Graph) -> None:
    expressions = graph.session.expressions
    masks = [dict() for _ in graph.blocks]
    all_bits = (1 << graph.session.bitness) - 1
    changed = True
    while changed:
        graph.session.budget.check("VM bit liveness")
        changed = False
        for index in range(len(graph.blocks) - 1, -1, -1):
            block = graph.blocks[index]
            demand = Demand(expressions)
            end = block.end
            if end.kind == "transfer":
                for value in end.registers + (end.target,):
                    demand.value(value, all_bits)
                demand.value(end.flags, 0x003F7FD7)
            else:
                successors = (
                    ((end.target, end.assignments),)
                    if end.kind == "next"
                    else (
                        (end.target, end.assignments),
                        (end.alternate, end.other_assignments),
                    )
                )
                for target, assignments in successors:
                    written = {slot for slot, _ in assignments}
                    for slot, value in assignments:
                        demand.value(value, masks[target].get(slot, 0))
                    for slot, mask in masks[target].items():
                        if slot not in written:
                            demand.cells[slot] = demand.cells.get(slot, 0) | mask
                if end.kind == "branch":
                    demand.value(end.condition, 1)
            for effect in block.effects:
                if effect[0] == "store":
                    demand.value(effect[1], all_bits)
                    demand.value(effect[2], (1 << (effect[3] * 8)) - 1)
            if demand.cells != masks[index]:
                changed = True
                masks[index] = demand.cells
    for block in graph.blocks:
        demand = Demand(expressions)
        end = block.end
        if end.kind == "transfer":
            end.registers = tuple(
                demand.value(value, all_bits) for value in end.registers
            )
            end.target = demand.value(end.target, all_bits)
            end.flags = demand.value(end.flags, 0x003F7FD7)
        else:
            end.assignments = tuple(
                (slot, demand.value(value, masks[end.target].get(slot, 0)))
                for slot, value in end.assignments
                if masks[end.target].get(slot, 0)
            )
            if end.kind == "branch":
                end.condition = demand.value(end.condition, 1)
                end.other_assignments = tuple(
                    (slot, demand.value(value, masks[end.alternate].get(slot, 0)))
                    for slot, value in end.other_assignments
                    if masks[end.alternate].get(slot, 0)
                )
        effects = []
        for effect in block.effects:
            if effect[0] == "store":
                effects.append(
                    (
                        "store",
                        demand.value(effect[1], all_bits),
                        demand.value(effect[2], (1 << (effect[3] * 8)) - 1),
                        *effect[3:],
                    )
                )
            else:
                effects.append(effect)
        block.effects = tuple(effects)


class Assembler:
    def __init__(self, bitness: int, base: int, rva: int) -> None:
        try:
            import keystone
        except ImportError as error:
            raise EnigmaFormatError(
                "Native generation requires the analysis extra"
            ) from error
        self.compiler = keystone.Ks(
            keystone.KS_ARCH_X86,
            keystone.KS_MODE_64 if bitness == 64 else keystone.KS_MODE_32,
        )
        self.code = bytearray()
        self.bitness = bitness
        self.base = base
        self.rva = rva
        self.labels: dict[tuple, int] = {}
        self.branches: list[tuple[int, tuple]] = []
        self.symbols: list[tuple[int, int, tuple]] = []
        self.relocations: set[int] = set()
        self.cache: dict[str, bytes] = {}
        self.decoder = decoder(bitness)

    @property
    def address(self) -> int:
        return self.base + self.rva + len(self.code)

    def emit(self, text: str) -> None:
        data = self.cache.get(text)
        if data is None:
            try:
                data = bytes(self.compiler.asm(text)[0])
            except Exception as error:
                raise EnigmaFormatError(
                    f"Cannot encode native instruction: {text}"
                ) from error
            self.cache[text] = data
        self.code.extend(data)

    def label(self, label: tuple) -> None:
        if label in self.labels:
            raise EnigmaFormatError("Duplicate generated code label")
        self.labels[label] = len(self.code)

    def jump(self, label: tuple, *, nonzero: bool | None = None) -> None:
        self.code.extend(
            b"\xe9" if nonzero is None else b"\x0f\x85" if nonzero else b"\x0f\x84"
        )
        self.branches.append((len(self.code), label))
        self.code.extend(bytes(4))

    def symbol(self, register: str, label: tuple) -> None:
        start = len(self.code)
        self.emit(f"{'movabs' if self.bitness == 64 else 'mov'} {register}, 0")
        instruction = next(
            iter(self.decoder.disasm(bytes(self.code[start:]), 0, count=1))
        )
        self.symbols.append(
            (start + instruction.imm_offset, instruction.imm_size, label)
        )
        self.relocations.add(self.rva + start + instruction.imm_offset)

    def finish(self) -> bytes:
        for offset, label in self.branches:
            if label not in self.labels:
                raise EnigmaFormatError("Generated branch has no successor")
            struct.pack_into("<i", self.code, offset, self.labels[label] - offset - 4)
        for offset, size, label in self.symbols:
            if label[0] == "imagebase":
                address = self.base
            elif label[0] == "host":
                address = self.base + label[1]
            elif label in self.labels:
                address = self.base + self.rva + self.labels[label]
            else:
                raise EnigmaFormatError(
                    f"Generated code has an unresolved {label[0]} symbol"
                )
            if not 0 <= address < 1 << (size * 8):
                raise EnigmaFormatError("Native symbol exceeds its address width")
            self.code[offset : offset + size] = address.to_bytes(size, "little")
        return bytes(self.code)


class FunctionEmitter:
    def __init__(
        self,
        assembler: Assembler,
        graph: Graph,
        index: int,
        starts: set[tuple[str, int]],
    ) -> None:
        self.assembler = assembler
        self.graph = graph
        self.expressions = graph.session.expressions
        self.bitness = graph.session.bitness
        self.width = self.bitness // 8
        self.index = index
        self.starts = starts
        self.a, self.b, self.c, self.bp, self.sp = (
            ("rax", "rdx", "rcx", "rbp", "rsp")
            if self.bitness == 64
            else ("eax", "edx", "ecx", "ebp", "esp")
        )
        self.inputs = len(REGISTERS[: 16 if self.bitness == 64 else 8]) + 1
        self.needed: set[int] = set()
        roots = []
        for block in graph.blocks:
            end = block.end
            if end.kind == "transfer":
                roots.extend(end.registers + (end.flags, end.target))
            else:
                roots.extend(
                    value for _, value in end.assignments + end.other_assignments
                )
                if end.condition is not None:
                    roots.append(end.condition)
            for effect in block.effects:
                if effect[0] == "store":
                    roots.extend(effect[1:3])
        while roots:
            value = roots.pop()
            if value in self.needed:
                continue
            self.needed.add(value)
            roots.extend(self.expressions.children(value))
        self.offsets = {
            value: (self.inputs + len(graph.cells) + position) * self.width
            for position, value in enumerate(sorted(self.needed))
        }
        self.exit_offset = (
            self.inputs + len(graph.cells) + len(self.offsets)
        ) * self.width
        self.locals = (self.exit_offset + (self.inputs + 2) * self.width + 15) & ~15
        self.gap = ((graph.session.stack - graph.session.minimum_stack + 255) & ~15) + (
            128 if self.bitness == 64 else 0
        )
        self.frame = self.locals + self.gap
        self.computed: set[int] = set()

    def memory(self, offset: int) -> str:
        return f"[{self.bp}+{offset}]"

    def input_memory(self, index: int) -> str:
        return self.memory(index * self.width)

    def cell_memory(self, slot: int) -> str:
        return self.memory((self.inputs + slot) * self.width)

    def temporary(self, value: int) -> str:
        return self.memory(self.offsets[value])

    def sized(self, register: str, width: int) -> str:
        family = {
            self.a: ("al", "ax", "eax", "rax"),
            self.b: ("dl", "dx", "edx", "rdx"),
            self.c: ("cl", "cx", "ecx", "rcx"),
        }[register]
        return family[{1: 0, 8: 0, 16: 1, 32: 2, 64: 3}[width]]

    def load(self, value: int, register: str) -> None:
        self.value(value)
        self.assembler.emit(f"mov {register}, {self.temporary(value)}")

    def value(self, value: int) -> None:
        if value in self.computed:
            return
        self.graph.session.budget.check("native expression generation")
        node = self.expressions.node(value)
        op, args, width = node.op, node.args, node.width
        emit = self.assembler.emit
        if op == "const":
            emit(f"mov {self.a}, {args[0]}")
        elif op == "input":
            emit(f"mov {self.a}, {self.input_memory(args[0])}")
        elif op == "cell":
            emit(f"mov {self.a}, {self.cell_memory(args[0])}")
        elif op == "unknown":
            raise EnigmaFormatError("Native output depends on an unresolved VM input")
        elif op == "private":
            raise EnigmaFormatError(
                "Native output contains an unresolved private VM address"
            )
        elif op in ("function", "continuation", "bytecode", "runtime", "imagebase"):
            if op == "function":
                label = (
                    (op, args[0]) if (op, args[0]) in self.starts else ("host", args[0])
                )
            else:
                label = (op, args[0]) if args else (op,)
            self.assembler.symbol(self.a, label)
        elif op in ("guest", "zero", "sign", "extract"):
            source = args[0]
            self.load(source, self.a)
            if op == "extract" and args[1]:
                emit(f"shr {self.a}, {args[1]}")
            old_width = self.expressions.node(source).width
            if op == "sign":
                if old_width < self.bitness:
                    emit(
                        f"movsx{'d' if old_width == 32 and self.bitness == 64 else ''} {self.a}, {self.sized(self.a, old_width)}"
                    )
            elif width < self.bitness:
                mask = (1 << width) - 1
                if mask < 1 << 31:
                    emit(f"and {self.a}, {mask}")
                else:
                    emit("mov eax, eax")
        elif op == "insert":
            old, new, offset, length = args
            self.value(new)
            self.value(old)
            emit(f"mov {self.b}, {self.temporary(new)}")
            emit(f"mov {self.a}, {self.temporary(old)}")
            if offset:
                emit(f"shl {self.b}, {offset}")
            mask = ((1 << self.bitness) - 1) ^ (((1 << length) - 1) << offset)
            emit(f"mov {self.c}, {mask}")
            emit(f"and {self.a}, {self.c}")
            emit(f"or {self.a}, {self.b}")
        elif op == "concat":
            for source in args:
                self.value(source)
            emit(f"xor {self.a}, {self.a}")
            offset = 0
            for source in args:
                emit(f"mov {self.b}, {self.temporary(source)}")
                if offset:
                    emit(f"shl {self.b}, {offset}")
                emit(f"or {self.a}, {self.b}")
                offset += self.expressions.node(source).width
        elif op == "load":
            self.load(args[0], self.a)
            segment = f"{args[1]}:" if args[1] in ("fs", "gs") else ""
            dest = self.a if width == self.bitness else "eax"
            if width in (8, 16):
                emit(
                    f"movzx {dest}, {'byte' if width == 8 else 'word'} ptr {segment}[{self.a}]"
                )
            else:
                emit(f"mov {dest}, {segment}[{self.a}]")
        elif op in ("not", "neg", "bswap"):
            self.load(args[0], self.a)
            emit(f"{op} {self.sized(self.a, width)}")
        elif op == "condition":
            self.load(args[1], self.a)
            emit(f"push {self.a}")
            emit("popfq" if self.bitness == 64 else "popfd")
            emit(f"set{CONDITION_CODES[args[0]]} al")
            emit("movzx eax, al")
        elif op == "select":
            condition, taken, other = args
            for child in args:
                self.value(child)
            emit(f"mov {self.c}, {self.temporary(condition)}")
            emit(f"mov {self.b}, {self.temporary(taken)}")
            emit(f"mov {self.a}, {self.temporary(other)}")
            emit(f"test {self.c}, {self.c}")
            emit(f"cmovne {self.a}, {self.b}")
        elif op == "flags":
            name, a, b, prior, _, operation_width = args
            for child in (a, b, prior):
                self.value(child)
            emit(f"mov {self.c}, {self.temporary(prior)}")
            emit(f"push {self.c}")
            emit("popfq" if self.bitness == 64 else "popfd")
            emit(f"mov {self.a}, {self.temporary(a)}")
            emit(f"mov {self.b}, {self.temporary(b)}")
            dest = self.sized(self.a, operation_width)
            source = self.sized(self.b, operation_width)
            if name in ("shl", "sal", "shr", "sar", "rol", "ror"):
                emit(f"mov {self.c}, {self.b}")
                emit(f"{name} {dest}, cl")
            elif name in ("inc", "dec", "neg"):
                if name == "neg":
                    emit(f"mov {self.a}, {self.b}")
                emit(f"{name} {dest}")
            elif name in ("mul", "imul"):
                emit(
                    f"{name} {source}"
                    if name == "mul" or operation_width == 8
                    else f"imul {dest}, {source}"
                )
            else:
                emit(f"{name} {dest}, {source}")
            emit("pushfq" if self.bitness == 64 else "pushfd")
            emit(f"pop {self.a}")
            # The actual instruction preserves the control flags supplied above.
        elif op in ("mulhi", "mulhi_signed"):
            self.value(args[0])
            self.value(args[1])
            emit(f"mov {self.a}, {self.temporary(args[0])}")
            emit(f"mov {self.b}, {self.temporary(args[1])}")
            emit(
                f"{'imul' if op == 'mulhi_signed' else 'mul'} {self.sized(self.b, width)}"
            )
            emit(
                "movzx eax,ah"
                if width == 8
                else f"mov {self.sized(self.a, width)}, {self.sized(self.b, width)}"
            )
        elif op == "divide":
            high, low, divisor, signed, remainder = args
            for child in (high, low, divisor):
                self.value(child)
            emit(f"mov {self.a}, {self.temporary(low)}")
            emit(f"mov {self.b}, {self.temporary(high)}")
            emit(f"mov {self.c}, {self.temporary(divisor)}")
            if width == 8:
                emit("mov ah,dl")
            emit(f"{'idiv' if signed else 'div'} {self.sized(self.c, width)}")
            if remainder:
                emit(
                    "movzx eax,ah"
                    if width == 8
                    else f"mov {self.sized(self.a, width)}, {self.sized(self.b, width)}"
                )
        elif op in (
            "add",
            "sub",
            "and",
            "or",
            "xor",
            "mul",
            "shl",
            "shr",
            "sar",
            "rol",
            "ror",
        ):
            self.value(args[0])
            self.value(args[1])
            emit(f"mov {self.a}, {self.temporary(args[0])}")
            emit(f"mov {self.b}, {self.temporary(args[1])}")
            dest, source = self.sized(self.a, width), self.sized(self.b, width)
            if op in ("shl", "shr", "sar", "rol", "ror"):
                emit(f"mov {self.c}, {self.b}")
                emit(f"{op} {dest}, cl")
            elif op == "mul":
                emit(f"mul {source}" if width == 8 else f"imul {dest}, {source}")
            else:
                emit(f"{op} {dest}, {source}")
        else:
            raise EnigmaFormatError(f"Unsupported native expression {op}")
        if width < self.bitness:
            if width < 32:
                emit(f"and {self.a}, {(1 << width) - 1}")
            elif self.bitness == 64:
                emit("mov eax, eax")
        emit(f"mov {self.temporary(value)}, {self.a}")
        self.computed.add(value)

    def assignments(self, values: tuple[tuple[int, int], ...]) -> None:
        for _, value in values:
            self.value(value)
        for slot, value in values:
            self.assembler.emit(f"mov {self.a}, {self.temporary(value)}")
            self.assembler.emit(f"mov {self.cell_memory(slot)}, {self.a}")

    def emit(self) -> None:
        assembler = self.assembler
        emit = assembler.emit
        registers = list(REGISTERS[: self.inputs - 1])
        if self.bitness == 32:
            registers = [name.replace("r", "e", 1) for name in registers]
        assembler.label(self.graph.start)
        emit("pushfq" if self.bitness == 64 else "pushfd")
        saved = [index for index in range(len(registers)) if index != 4]
        for index in saved:
            emit(f"push {registers[index]}")
        emit(f"lea {self.sp}, [{self.sp}-{self.frame}]")
        emit(f"mov {self.bp}, {self.sp}")
        overhead = (len(saved) + 1) * self.width
        for index in range(self.inputs):
            if index == 4:
                emit(f"lea {self.a}, {self.memory(self.frame + overhead)}")
            else:
                offset = (
                    self.frame
                    + (
                        len(saved)
                        if index == self.inputs - 1
                        else len(saved) - saved.index(index) - 1
                    )
                    * self.width
                )
                emit(f"mov {self.a}, {self.memory(offset)}")
            emit(f"mov {self.input_memory(index)}, {self.a}")
        for block_index, block in enumerate(self.graph.blocks):
            assembler.label(("block", self.index, block_index))
            self.computed.clear()
            for effect in block.effects:
                if effect[0] == "read":
                    if effect[1] in self.needed:
                        self.value(effect[1])
                elif effect[0] == "store":
                    address, value, size, segment = effect[1:]
                    self.value(address)
                    self.value(value)
                    emit(f"mov {self.a}, {self.temporary(address)}")
                    emit(f"mov {self.b}, {self.temporary(value)}")
                    prefix = f"{segment}:" if segment in ("fs", "gs") else ""
                    emit(f"mov {prefix}[{self.a}], {self.sized(self.b, size * 8)}")
            end = block.end
            if end.kind == "transfer":
                values = end.registers + (end.flags, end.target)
                for value in values:
                    self.value(value)
                for index, value in enumerate(values):
                    emit(f"mov {self.a}, {self.temporary(value)}")
                    emit(
                        f"mov {self.memory(self.exit_offset + index * self.width)}, {self.a}"
                    )
                target_index = len(end.registers) + 1
                emit(f"mov {self.a}, {self.memory(self.exit_offset + 4 * self.width)}")
                emit(
                    f"mov {self.b}, {self.memory(self.exit_offset + target_index * self.width)}"
                )
                emit(f"mov [{self.a}-{self.width}], {self.b}")
                emit(
                    f"push {'qword' if self.bitness == 64 else 'dword'} ptr {self.memory(self.exit_offset + len(end.registers) * self.width)}"
                )
                emit("popfq" if self.bitness == 64 else "popfd")
                for index, register in enumerate(registers):
                    if index not in (4, 5):
                        emit(
                            f"mov {register}, {self.memory(self.exit_offset + index * self.width)}"
                        )
                emit(f"mov {self.sp}, {self.memory(self.exit_offset + 4 * self.width)}")
                emit(f"lea {self.sp}, [{self.sp}-{self.width}]")
                emit(f"mov {self.bp}, {self.memory(self.exit_offset + 5 * self.width)}")
                emit("ret")
            elif end.kind == "next":
                self.assignments(end.assignments)
                assembler.jump(("block", self.index, end.target))
            else:
                self.value(end.condition)
                emit(f"mov {self.a}, {self.temporary(end.condition)}")
                emit(f"test {self.a}, {self.a}")
                alternate = ("edge", self.index, block_index)
                assembler.jump(alternate, nonzero=True)
                computed = self.computed.copy()
                self.assignments(end.assignments)
                assembler.jump(("block", self.index, end.target))
                assembler.label(alternate)
                self.computed = computed
                self.assignments(end.other_assignments)
                assembler.jump(("block", self.index, end.alternate))


def generate(graphs: list[Graph], image_base: int, rva: int) -> NativeProgram:
    if not graphs:
        raise EnigmaFormatError("No VM graphs were recovered")
    bitness = graphs[0].session.bitness
    assembler = Assembler(bitness, image_base, rva)
    starts = {graph.start for graph in graphs}
    for index, graph in enumerate(graphs):
        prepare(graph)
        FunctionEmitter(assembler, graph, index, starts).emit()
    code_end = len(assembler.code)
    data_symbols = {
        label
        for _, _, label in assembler.symbols
        if label[0] in ("bytecode", "runtime")
    }
    data = b""
    if data_symbols:
        profile = graphs[0].session.profile
        spans = []
        for kind, offset in data_symbols:
            if kind == "runtime":
                if not 0 <= offset < len(profile.loader):
                    raise EnigmaFormatError("Runtime data symbol is outside its image")
                spans.append((0, len(profile.loader)))
                continue
            span = next(
                (
                    (start, start + len(stream))
                    for start, (_, stream) in zip(
                        profile.runtime.stream_offsets, profile.runtime.streams
                    )
                    if start <= offset < start + len(stream)
                ),
                None,
            )
            if span is None:
                raise EnigmaFormatError("Bytecode data symbol is outside its stream")
            spans.append(span)
        first = min(start for start, _ in spans)
        last = max(end for _, end in spans)
        # A shared span preserves pointer identity and subtraction across streams.
        padding = (first - len(assembler.code)) & 15
        assembler.code.extend(bytes(padding))
        for label in data_symbols:
            assembler.labels[label] = len(assembler.code) + label[1] - first
        data = profile.loader[first:last]
        assembler.code.extend(data)
    code = assembler.finish()
    instructions = list(decoder(bitness).disasm(code[:code_end], image_base + rva))
    if sum(instruction.size for instruction in instructions) != code_end:
        raise EnigmaFormatError("Generated machine code does not completely decode")
    boundaries = {instruction.address for instruction in instructions}
    end = image_base + rva + code_end
    for instruction in instructions:
        if instruction.mnemonic.startswith("j") and instruction.operands[0].type == 2:
            target = instruction.operands[0].imm
            if image_base + rva <= target < end and target not in boundaries:
                raise EnigmaFormatError(
                    "Generated branch does not target an instruction boundary"
                )
    names = {
        image_base + rva + offset: (
            f"vm_{label[1]:08x}"
            if label[0] == "function"
            else f"continuation_{label[1]:08x}"
            if label[0] == "continuation"
            else f"block_{label[1]}_{label[2]}"
        )
        for label, offset in assembler.labels.items()
        if label[0] in ("function", "continuation", "block")
    }
    lines = []
    for instruction in instructions:
        if instruction.address in names:
            lines.append(f"{names[instruction.address]}:")
        lines.append(f"    {instruction.mnemonic} {instruction.op_str}".rstrip())
    if data_symbols:
        if padding:
            lines.append("    db " + ", ".join("0x00" for _ in range(padding)))
        lines.append(f"runtime_data_{first:08x}:")
        for kind, symbol in sorted(data_symbols):
            lines.append(
                f"{kind}_{symbol:08x} equ runtime_data_{first:08x} + {symbol - first}"
            )
        for offset in range(0, len(data), 16):
            graphs[0].session.budget.check("native data listing")
            lines.append(
                "    db "
                + ", ".join(f"0x{value:02x}" for value in data[offset : offset + 16])
            )
    entries = {start: rva + assembler.labels[start] for start in starts}
    return NativeProgram(
        code,
        rva,
        entries,
        tuple(sorted(assembler.relocations)),
        "\n".join(lines) + "\n",
        sum(len(graph.blocks) for graph in graphs),
    )
