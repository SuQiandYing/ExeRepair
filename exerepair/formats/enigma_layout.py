"""Recover context fields from token operands and native field consumers."""

from __future__ import annotations

from dataclasses import dataclass

from .enigma import EnigmaFormatError, PEImage
from .enigma_cpu import Budget, CPU, CodeImage, interpret
from .enigma_expr import Expressions, Facts, Value
from .enigma_loader import RuntimeRecords, _copy_groups, integer, take
from .enigma_static import decoder
from .enigma_unpack import EnigmaLayout


def unique(values, description: str):
    values = sorted(set(values))
    if len(values) != 1:
        raise EnigmaFormatError(
            f"Cannot uniquely derive {description}: {len(values)} candidates"
        )
    return values[0]


def decode(image: bytes, at: int, bitness: int, extent: int = 128):
    if not 0 <= at < len(image):
        return []
    return list(decoder(bitness).disasm(image[at : at + extent], at))


def reg(instruction, operand: int, name: str) -> bool:
    operands = instruction.operands
    return (
        len(operands) > operand
        and operands[operand].type == 1
        and instruction.reg_name(operands[operand].reg) == name
    )


def memory(
    instruction,
    operand: int,
    base: str,
    displacement: int,
    *,
    index: str = "",
    scale: int = 1,
) -> bool:
    operands = instruction.operands
    if len(operands) <= operand or operands[operand].type != 3:
        return False
    item = operands[operand].mem
    return (
        (instruction.reg_name(item.base) if item.base else "") == base
        and (instruction.reg_name(item.index) if item.index else "") == index
        and item.disp & 0xFFFFFFFF == displacement & 0xFFFFFFFF
        and (not index or item.scale == scale)
    )


def literal(instruction, operand: int, value: int) -> bool:
    operands = instruction.operands
    return (
        len(operands) > operand
        and operands[operand].type == 2
        and operands[operand].imm & 0xFFFFFFFF == value & 0xFFFFFFFF
    )


def load(instruction, dest: str, base: str, offset: int) -> bool:
    return (
        instruction.mnemonic == "mov"
        and reg(instruction, 0, dest)
        and memory(instruction, 1, base, offset)
    )


def add(instruction, dest: str, base: str, offset: int) -> bool:
    return (
        instruction.mnemonic == "add"
        and reg(instruction, 0, dest)
        and memory(instruction, 1, base, offset)
    )


def bootstrap(image: bytes, runtime: RuntimeRecords) -> tuple[int, int]:
    if runtime.bitness != 32:
        return 0, 0
    pe = PEImage.parse(image)
    code = decode(image, pe.entry_rva, 32, 64)
    if (
        len(code) < 5
        or code[0].mnemonic != "push"
        or not literal(code[0], 0, runtime.header)
    ):
        raise EnigmaFormatError("Runtime entry does not pass its token header")
    if any(item.mnemonic != "push" or item.operands[0].type != 3 for item in code[1:3]):
        raise EnigmaFormatError("Unsupported runtime initializer arguments")
    initializer = code[3]
    calls = [
        item
        for item in code[4:]
        if item.mnemonic == "call" and item.operands[0].type == 2
    ]
    if initializer.mnemonic != "call" or initializer.operands[0].type != 2 or not calls:
        raise EnigmaFormatError("Runtime entry has no initializer/startup calls")
    startup = decode(image, calls[0].operands[0].imm, 32)
    for index, branch in enumerate(startup):
        if (
            branch.mnemonic != "jmp"
            or branch.operands[0].type != 2
            or branch.operands[0].imm <= branch.address + branch.size
        ):
            continue
        target = branch.operands[0].imm
        anchors = [item for item in startup[index + 1 :] if item.address < target]
        if (
            len(anchors) != 3
            or any(
                item.mnemonic != "call" or item.operands[0].type != 2
                for item in anchors
            )
            or anchors[0].operands[0].imm != initializer.operands[0].imm
        ):
            continue
        dispatch, trampoline = (item.operands[0].imm for item in anchors[1:])
        entry = decode(image, dispatch, 32, 2)
        stub = decode(image, trampoline, 32, 7)
        if [item.mnemonic for item in entry] not in (
            ["pushal", "pushfd"],
            ["pushad", "pushfd"],
        ):
            raise EnigmaFormatError("Token dispatcher does not save the machine state")
        if (
            len(stub) < 2
            or stub[0].mnemonic != "jmp"
            or not memory(stub[0], 0, "", stub[0].operands[0].mem.disp)
            or stub[1].mnemonic != "ret"
        ):
            raise EnigmaFormatError("Invalid template dispatcher trampoline")
        return dispatch, trampoline
    raise EnigmaFormatError("Runtime startup does not identify its interpreters")


@dataclass(frozen=True, slots=True)
class ImportFields:
    descriptor: int
    name_key: int
    flag_size: int
    license_key: int | None = None


class Tokens:
    def __init__(self, image: bytes, runtime: RuntimeRecords) -> None:
        self.image = image
        self.runtime = runtime
        self.records = runtime.records
        self.base = PEImage.parse(image).image_base
        self.expressions = Expressions(32)
        mapped = CodeImage(32)
        mapped.map(self.base, image)
        self.cpu = CPU(
            mapped,
            self.expressions,
            stack=0x20080000,
            private=((0x12000000, 0x12000100), (0x20060000, 0x20090000)),
        )
        self.extensions: dict[int, tuple[Value, ...]] = {}
        self.accesses: dict[int, tuple[int, int, int] | None] = {}
        self.budget = Budget()

    def field(self, index: int, offset: int) -> int:
        return integer(self.records[index], offset)

    def call(self, index: int) -> int | None:
        return (
            self.field(index, 28)
            if self.field(index, 0) == 0x60 and self.field(index, 12) == 0x90
            else None
        )

    def extension_state(self, index: int, inputs: tuple[Value, ...]):
        if self.field(index, 0) != 0x231:
            raise EnigmaFormatError("Expected a native token extension")
        target = self.base + self.field(index, 4)
        state = self.cpu.initial(target)
        state.registers[0] = self.cpu.constant(self.base)
        state.registers[1] = self.cpu.constant(0x12000000)
        state.registers[2] = self.cpu.constant(self.base)
        state.registers[3] = self.cpu.constant(target)
        for position, value in enumerate(
            (0x30000000, index, self.base + self.runtime.record_offsets[index] + 8)
        ):
            self.cpu.write(
                state,
                self.cpu.constant(self.cpu.stack + position * 4),
                4,
                self.cpu.constant(value),
            )
        for register, value in enumerate(inputs):
            self.cpu.write(
                state, self.cpu.constant(0x12000000 + register * 4), 4, value
            )
        self.cpu.write(state, self.cpu.constant(0x12000050), 4, state.flags)
        return state

    def extension(self, index: int) -> tuple[Value, ...]:
        if index in self.extensions:
            return self.extensions[index]
        inputs = tuple(
            Value(
                self.expressions.input(100 + register),
                Facts.const(self.cpu.stack - 0x10000, 32) if register == 4 else Facts(),
            )
            for register in range(8)
        )
        initial = self.extension_state(index, inputs)
        states = interpret(self.cpu, initial, 0x30000000, budget=self.budget)
        outputs = []
        for state in states:
            if state.registers[0].get(self.expressions) != index + 1:
                raise EnigmaFormatError("Native token extension is not sequential")
            outputs.append(
                tuple(
                    self.cpu.read(
                        state, self.cpu.constant(0x12000000 + register * 4), 4
                    )
                    for register in range(8)
                )
            )
        if any(
            tuple(value.expr for value in output)
            != tuple(value.expr for value in outputs[0])
            for output in outputs[1:]
        ):
            raise EnigmaFormatError(
                "Native token extension depends on an unresolved branch"
            )
        self.extensions[index] = outputs[0]
        return outputs[0]

    def scalar(self, index: int, register: int) -> int | None:
        if self.field(index, 0) == 0x231:
            return self.extension(index)[register].get(self.expressions)
        if (
            self.field(index, 0) == 0x52
            and self.field(index, 12) == 0x8C
            and self.field(index, 16) == 0x25 + register
            and self.field(index, 32) == 0x8F
        ):
            return self.field(index, 48)
        return None

    def offset(self, index: int, register: int) -> int | None:
        if (
            self.field(index, 0) == 0x4D
            and self.field(index, 12) == 0x8C
            and self.field(index, 16) == 0x25 + register
            and self.field(index, 32) == 0x8F
        ):
            return self.field(index, 48)
        if self.field(index, 0) != 0x231:
            return None
        output = self.extension(index)
        if any(
            value.expr != self.expressions.input(100 + r)
            for r, value in enumerate(output)
            if r != register
        ):
            return None
        value = self.expressions.node(output[register].expr)
        if value.op == "add":
            a, b = value.args
            if a == self.expressions.input(100 + register):
                return self.expressions.literal(b)
            if b == self.expressions.input(100 + register):
                return self.expressions.literal(a)
        if value.op == "sub" and value.args[0] == self.expressions.input(
            100 + register
        ):
            delta = self.expressions.literal(value.args[1])
            return None if delta is None else -delta & 0xFFFFFFFF
        return None

    def register_copy(self, index: int, dest: int, source: int) -> bool:
        if self.field(index, 0) == 0x231:
            return self.extension(index)[dest].expr == self.expressions.input(
                100 + source
            )
        return (
            self.field(index, 0) == 0x52
            and self.field(index, 12) == 0x8C
            and self.field(index, 16) == 0x25 + dest
            and self.field(index, 32) == 0x8C
            and self.field(index, 36) == 0x25 + source
        )

    def access(self, index: int) -> tuple[int, int, int] | None:
        if self.field(index, 0) != 0x231:
            register = self.field(index, 36)
            if (
                self.field(index, 32) == 0x8D
                and 0x25 <= register <= 0x2C
                and self.field(index, 40) == 0
                and not self.field(index, 44) & 1
            ):
                return (
                    register - 0x25,
                    self.field(index, 48),
                    (self.field(index, 44) >> 8 & 255) // 8,
                )
            return None
        if index in self.accesses:
            return self.accesses[index]
        inputs = tuple(
            self.cpu.constant(0x41080000 + register * 0x100000) for register in range(8)
        )
        found = []

        def observe(state):
            instruction = self.cpu.image.instruction(state.pc)
            if instruction.mnemonic != "lea":
                for operand in instruction.operands:
                    if operand.type == 3:
                        address = self.cpu.address(state, instruction, operand).get(
                            self.expressions
                        )
                        if address is not None and 0x41000000 <= address < 0x41800000:
                            register = (address - 0x41000000) // 0x100000
                            found.append(
                                (
                                    register,
                                    (address - inputs[register].get(self.expressions))
                                    & 0xFFFFFFFF,
                                    operand.size,
                                )
                            )
                            return True
            return False

        interpret(
            self.cpu,
            self.extension_state(index, inputs),
            0x30000000,
            budget=self.budget,
            observer=observe,
        )
        result = unique(found, "extension memory operand") if found else None
        self.accesses[index] = result
        return result

    def copy_function(self, target: int) -> bool:
        prefix = decode(self.image, target, 32, 8)
        if (
            len(prefix) < 3
            or prefix[0].mnemonic != "xchg"
            or {prefix[0].reg_name(op.reg) for op in prefix[0].operands}
            != {"eax", "edx"}
            or prefix[1].mnemonic != "call"
            or prefix[1].operands[0].type != 2
            or prefix[2].mnemonic != "ret"
        ):
            return False
        code = decode(self.image, prefix[1].operands[0].imm, 32, 104)
        names = {item.mnemonic for item in code}
        return "rep movsd" in names and "rep movsb" in names

    def projection(self) -> tuple[tuple[int, int], ...]:
        groups = []
        previous = -100
        for index in range(5, len(self.records)):
            target = self.call(index)
            if target is None or not self.copy_function(target):
                continue
            size = self.scalar(index - 5, 3)
            dest = self.offset(index - 3, 0)
            if (
                size is None
                or size < 8
                or not dest
                or not self.register_copy(index - 2, 1, 3)
                or not self.register_copy(index - 1, 2, 6)
            ):
                continue
            if index - previous != 7:
                groups.append([])
            groups[-1].append((dest, size))
            previous = index
        groups = [
            tuple(group)
            for group in groups
            if len(group) >= 3
            and all(a + size <= b for (a, size), (b, _) in zip(group, group[1:]))
            and group[-1][1] > max(size for _, size in group[:-1])
        ]
        return unique(groups, "serialized configuration projection")

    def suffix(self) -> int:
        found = []
        for index in range(2, len(self.records) - 2):
            compare, branch = self.records[index : index + 2]
            if (
                not all(
                    integer(compare, at) == value
                    for at, value in (
                        (0, 0x50),
                        (12, 0x8D),
                        (16, 0x25),
                        (32, 0x8F),
                        (48, 0),
                    )
                )
                or integer(compare, 24) >> 8 & 255 != 8
                or integer(branch, 0) != 0x2C
            ):
                continue
            if self.field(index + 2, 0) != 0x232 and self.call(index + 2) is None:
                continue
            end = integer(branch, 28)
            if not index + 8 < end <= len(self.records):
                continue
            for call in range(index + 8, end - 1):
                target = self.call(call)
                if (
                    target is None
                    or not self.copy_function(target)
                    or self.scalar(call - 1, 1) != 16
                ):
                    continue
                digest, source = self.records[call - 8], self.records[call - 4]
                if (
                    not all(
                        integer(digest, at) == value
                        for at, value in ((0, 0x51), (16, 0x26), (32, 0x8D), (36, 0x29))
                    )
                    or not all(
                        integer(source, at) == value
                        for at, value in ((0, 0x51), (16, 0x27), (32, 0x8D), (36, 0x29))
                    )
                    or integer(digest, 48) != integer(source, 48)
                    or self.call(call - 5) is None
                ):
                    continue
                for cursor in (3, 6, 7):
                    if self.offset(call + 1, cursor) != 16:
                        continue
                    append = self.records[call - 2]
                    valid = all(
                        integer(append, at) == value
                        for at, value in (
                            (0, 0x4D),
                            (12, 0x8C),
                            (16, 0x25),
                            (32, 0x8C),
                            (36, 0x25 + cursor),
                        )
                    )
                    if integer(append, 0) == 0x231:
                        expression = self.expressions.binary(
                            "add",
                            self.expressions.input(100),
                            self.expressions.input(100 + cursor),
                            32,
                        )
                        outputs = self.extension(call - 2)
                        valid = outputs[0].expr == expression and all(
                            value.expr == self.expressions.input(100 + r)
                            for r, value in enumerate(outputs[1:], 1)
                        )
                    if valid and self.access(index - 1) == (0, 0, 4):
                        found.append(integer(compare, 28))
                        break
        return unique(found, "machine-bound section key guard")

    def entry_cipher(self, data: int, entry: int, end: int) -> dict[str, int] | None:
        def operand(index, op, dest, kind, base):
            record = self.records[index]
            return (
                integer(record, 48)
                if all(
                    integer(record, at) == value
                    for at, value in (
                        (0, op),
                        (12, 0x8C),
                        (16, 0x25 + dest),
                        (32, kind),
                        (36, 0x25 + base),
                    )
                )
                else None
            )

        found = []
        for call in range(19, len(self.records) - 10):
            if (
                operand(call - 5, 0x51, 2, 0x8D, 0) != entry
                or operand(call - 19, 0x4D, 0, 0x8D, 2) != data
                or self.call(call) is None
                or self.scalar(call - 1, 1) != 4
                or self.offset(call - 2, 0) != entry
            ):
                continue
            offset = operand(call - 16, 0x4D, 0, 0x8D, 2)
            bias = self.offset(call - 15, 0)
            local = operand(call - 14, 0x51, 1, 0x8D, 5)
            length = operand(call - 11, 0x52, 2, 0x8D, 2)
            digest = operand(call + 6, 0x51, 2, 0x8D, 0)
            if (
                None in (offset, bias, local, length, digest)
                or self.call(call - 10) is None
                or operand(call - 9, 0x51, 0, 0x8D, 5) != local
                or self.field(call - 8, 0) != 0x5A
                or operand(call + 7, 0x51, 0, 0x8D, 5) != local
                or self.scalar(call + 8, 1) != 16
                or self.call(call + 9) is None
            ):
                continue
            if (
                not data <= offset <= entry - 4
                or not entry <= length <= end - 4
                or not entry <= digest <= end - 16
            ):
                raise EnigmaFormatError(
                    "Encoded entry consumer crosses its context block"
                )
            found.append((offset, bias, length, digest))
        if not found:
            return None
        return dict(
            zip(
                ("offset", "bias", "length", "digest"),
                unique(found, "encoded entry consumer"),
            )
        )

    def import_fields(
        self, data: int, header_end: int, context_size: int
    ) -> ImportFields:
        getters = []
        for index in range(len(self.records) - 5):
            target = self.call(index)
            code = [] if target is None else decode(self.image, target, 32, 8)
            if (
                len(code) < 2
                or code[0].mnemonic != "add"
                or not reg(code[0], 0, "eax")
                or code[0].operands[1].type != 2
                or code[1].mnemonic != "ret"
            ):
                continue
            key = code[0].operands[1].imm
            access = self.access(index + 4)
            if (
                key > 0
                and key + 16 <= data
                and self.field(index + 1, 0) == 0x5A
                and access is not None
                and access[0] == 0
                and access[2] == 4
                and data <= access[1] < header_end - 11
            ):
                getters.append((index, key, access[1]))
        getter, key_offset, descriptor = unique(getters, "import buffer getter")
        reads = []
        cipher = parser = None
        for index in range(getter + 1, min(getter + 128, len(self.records))):
            if cipher is None:
                access = self.access(index)
                if access is not None:
                    reads.append(access)
                cipher = self.call(index)
            if self.field(index, 0) == 0x232:
                parser = self.field(index, 28)
                break
            target = self.call(index)
            if (
                target is not None
                and decode(self.image, target, 32, 5)[0].mnemonic == "jmp"
            ):
                try:
                    parser = self.stub_token(target)
                except EnigmaFormatError:
                    continue
                break
        if (
            cipher is None
            or parser is None
            or parser >= len(self.records)
            or (2, data, 4) not in reads
            or (2, descriptor + 4, 4) not in reads
        ):
            raise EnigmaFormatError(
                "Import source/decrypt/parser consumers do not agree"
            )
        flags = []
        names = []
        for index in range(parser, min(parser + 512, len(self.records))):
            raw = self.records[index]
            if integer(raw, 0) == 0x61:
                break
            if index >= 2 and all(
                integer(raw, at) == value
                for at, value in ((0, 0x58), (12, 0x8D), (32, 0x8F), (48, 1))
            ):
                advance = self.records[index - 1]
                size = (
                    1
                    if all(
                        integer(advance, at) == value
                        for at, value in ((0, 2), (12, 0x8C), (16, 0x28))
                    )
                    else self.offset(index - 1, 3)
                )
                if size in (1, 4):
                    save = self.records[index - 2]
                    if (
                        integer(save, 0) != 0x52
                        or integer(save, 12) != 0x8D
                        or integer(save, 24) >> 8 & 255 != size * 8
                    ):
                        raise EnigmaFormatError(
                            "Import flag width differs from cursor advance"
                        )
                    flags.append(size)
            if index >= 8 and self.call(index) == cipher:
                offset = self.offset(index - 8, 2)
                if offset is not None and offset + 17 <= context_size:
                    names.append(offset + 1)
        licenses = []
        for index in range(5, len(self.records)):
            target = self.call(index)
            code = [] if target is None else decode(self.image, target, 32, 32)
            if len(code) < 9:
                continue
            push, zero, read, xor, increment, compare, branch, pop, ret = code[:9]
            if (
                push.mnemonic != "push"
                or not reg(push, 0, "ebx")
                or zero.mnemonic != "xor"
                or not reg(zero, 0, "ecx")
                or not reg(zero, 1, "ecx")
                or not load_index(read, "ebx", "edx", "ecx", 0)
                or xor.mnemonic != "xor"
                or not memory(xor, 0, "eax", key_offset, index="ecx", scale=4)
                or not reg(xor, 1, "ebx")
                or increment.mnemonic != "inc"
                or not reg(increment, 0, "ecx")
                or compare.mnemonic != "cmp"
                or not literal(compare, 1, 4)
                or branch.mnemonic != "jne"
                or branch.operands[0].imm != read.address
                or pop.mnemonic != "pop"
                or not reg(pop, 0, "ebx")
                or ret.mnemonic != "ret"
            ):
                continue
            address, before, reload = (
                self.records[index - offset] for offset in (3, 5, 2)
            )
            offset = integer(address, 48)
            if (
                offset < header_end
                or offset + 16 > context_size
                or not all(
                    integer(address, at) == value
                    for at, value in (
                        (0, 0x51),
                        (12, 0x8C),
                        (16, 0x27),
                        (32, 0x8D),
                        (36, 0x25),
                    )
                )
            ):
                continue
            if (
                all(
                    integer(before, at) == integer(reload, at) == value
                    for at, value in ((0, 0x52), (16, 0x25), (32, 0x8D), (36, 0))
                )
                and integer(before, 48) == integer(reload, 48)
                and self.access(index - 4) == self.access(index - 1) == (0, 0, 4)
            ):
                licenses.append(offset)
        licenses = sorted(set(licenses))
        if len(licenses) > 1:
            raise EnigmaFormatError("Ambiguous import buffer XOR key source")
        return ImportFields(
            descriptor,
            unique(names, "import name key"),
            unique(flags, "import flag width"),
            licenses[0] if licenses else None,
        )

    def stub_token(self, target: int) -> int:
        dispatch, _ = bootstrap(self.image, self.runtime)
        initial = self.cpu.initial(self.base + target)
        self.cpu.write(
            initial, self.cpu.constant(self.cpu.stack), 4, self.cpu.constant(0x30000000)
        )
        states = interpret(self.cpu, initial, self.base + dispatch, budget=self.budget)
        encoded = [
            self.cpu.required(
                self.cpu.read(state, state.registers[4], 4), "API forwarding token"
            )
            ^ self.runtime.key
            for state in states
        ]
        return unique(encoded, "API forwarding token")

    def hooks(self) -> dict[int, tuple[str, str]]:
        def global_field(index, register):
            raw = self.records[index]
            if (
                all(
                    integer(raw, at) == value
                    for at, value in (
                        (0, 0x52),
                        (12, 0x8C),
                        (16, 0x25 + register),
                        (32, 0x8D),
                        (36, 0),
                        (40, 0),
                    )
                )
                and integer(raw, 44) & 1
            ):
                return integer(raw, 48)
            return None

        registries = []
        for index in range(1, len(self.records) - 2):
            hooks, names = global_field(index, 3), global_field(index + 1, 0)
            count = self.scalar(index - 1, 6)
            if hooks is None or names is None or not count:
                continue
            for end in range(index + 4, min(index + 64, len(self.records) - 1)):
                decrement, branch = self.records[end : end + 2]
                if (
                    not all(
                        integer(decrement, at) == value
                        for at, value in ((0, 1), (12, 0x8C), (16, 0x2B))
                    )
                    or integer(branch, 0) != 0x2D
                    or integer(branch, 12) != 0x90
                    or not index + 2 <= integer(branch, 28) < end
                ):
                    continue
                step = self.records[end - 2]
                stride = self.offset(end - 1, 3)
                if (
                    all(
                        integer(step, at) == value
                        for at, value in ((0, 0x4D), (12, 0x8D), (32, 0x8F), (48, 8))
                    )
                    and stride is not None
                    and stride >= 4
                    and stride % 4 == 0
                ):
                    registries.append((names, hooks, count, stride))
                break
        names, hooks, count, stride = unique(registries, "API registry loop")
        names = integer(self.image, names) - self.base
        hooks = integer(self.image, hooks) - self.base
        take(self.image, names, count * 8)
        take(self.image, hooks, count * stride)
        columns = []
        for offset in range(0, stride, 4):
            tokens = []
            for index in range(count):
                target = (
                    integer(self.image, hooks + index * stride + offset) - self.base
                )
                code = decode(self.image, target, 32, 15)
                if (
                    not code
                    or code[0].mnemonic != "jmp"
                    or code[0].operands[0].type != 2
                ):
                    break
                try:
                    token = self.stub_token(target)
                except EnigmaFormatError:
                    break
                if token >= len(self.records):
                    break
                tokens.append(token)
            if len(tokens) == count:
                columns.append(tuple(tokens))
        column = unique(columns, "API registry target column")
        result = {}
        for index, token in enumerate(column):
            if token in result:
                raise EnigmaFormatError("Duplicate API forwarding token")
            result[token] = tuple(
                runtime_string(
                    self.image,
                    integer(self.image, names + index * 8 + field * 4) - self.base,
                )
                for field in range(2)
            )
        return result


def load_index(instruction, dest: str, base: str, index: str, offset: int) -> bool:
    return (
        instruction.mnemonic == "mov"
        and reg(instruction, 0, dest)
        and memory(instruction, 1, base, offset, index=index, scale=4)
    )


def wide_suffix(runtime: RuntimeRecords) -> int:
    found = []
    records = runtime.records
    for index in range(1, len(records) - 3):
        load_record, compare, branch = records[index - 1 : index + 2]
        if (
            not all(
                integer(load_record, at) == value
                for at, value in ((0, 0x52), (20, 0x35), (40, 0x8D), (44, 0))
            )
            or not integer(load_record, 52) & 1
            or not all(
                integer(compare, at) == value
                for at, value in (
                    (0, 0x50),
                    (16, 0x8D),
                    (20, 0x35),
                    (24, 0),
                    (40, 0x8F),
                )
            )
            or integer(compare, 28) >> 8 & 255 != 8
            or integer(compare, 56, 8)
            or integer(branch, 0) != 0x2C
            or integer(branch, 16) != 0x90
            or integer(records[index + 2], 0) != 0x232
        ):
            continue
        end = integer(branch, 32, 8)
        if not index + 12 < end <= len(records):
            continue
        append, length, source = (records[end - offset] for offset in (2, 4, 5))
        if (
            not all(
                integer(append, at) == value
                for at, value in ((0, 0x4D), (16, 0x8D), (20, 0x3A), (40, 0x8F))
            )
            or integer(append, 56, 8) != 16
            or not all(
                integer(length, at) == value
                for at, value in ((0, 0x52), (20, 0x2D), (40, 0x8F))
            )
            or integer(length, 56, 8) != 16
            or not all(
                integer(source, at) == value
                for at, value in ((0, 0x51), (20, 0x37), (40, 0x8D), (44, 0x3A))
            )
            or integer(records[end - 3], 0) != 0x60
        ):
            continue
        if any(
            all(
                integer(raw, at) == value
                for at, value in ((0, 0x51), (20, 0x3D), (40, 0x8D), (44, 0x3A))
            )
            and integer(raw, 56, 8) == integer(source, 56, 8)
            for raw in records[index + 3 : end - 5]
        ):
            found.append(integer(compare, 32, 8))
    return unique(found, "x64 machine-bound section key guard")


def runtime_string(image: bytes, at: int) -> str:
    if not 0 <= at < len(image):
        raise EnigmaFormatError("API registry string is outside runtime")
    end = image.find(b"\0", at)
    if end <= at or any(not 32 <= value < 127 for value in image[at:end]):
        raise EnigmaFormatError("Invalid or unterminated API registry string")
    return image[at:end].decode("ascii")


def wide_hooks(image: bytes, runtime: RuntimeRecords) -> dict[int, tuple[str, str]]:
    def global_field(record):
        if (
            all(
                integer(record, at) == value
                for at, value in ((0, 0x51), (40, 0x8D), (44, 0), (48, 0))
            )
            and integer(record, 52) & 1
        ):
            offset = integer(record, 56, 8)
            return offset if offset < 1 << 32 else None
        return None

    registries = []
    records = runtime.records
    for index in range(1, len(records) - 16):
        shift = records[index - 1]
        names = global_field(records[index])
        if (
            names is None
            or not all(
                integer(shift, at) == value
                for at, value in ((0, 0x28), (20, 0x35), (40, 0x8F))
            )
            or integer(shift, 56, 8) != 4
        ):
            continue
        stride = hooks = None
        for raw in records[index + 1 : index + 16]:
            if all(
                integer(raw, at) == value
                for at, value in ((0, 9), (20, 0x37), (44, 0x35), (64, 0x8F))
            ):
                stride = integer(raw, 80, 8)
            if stride is not None and global_field(raw) is not None:
                hooks = global_field(raw)
            if (
                all(
                    integer(raw, at) == value
                    for at, value in ((0, 0x50), (16, 0x8D), (20, 0x3A), (40, 0x8F))
                )
                and stride is not None
                and hooks is not None
            ):
                if stride >= 8 and stride % 8 == 0:
                    registries.append((names, hooks, stride, integer(raw, 56, 8) + 1))
                break
    names, hooks, stride, count = unique(registries, "x64 API registry")
    take(image, names, count * 16)
    take(image, hooks, count * stride)
    base = PEImage.parse(image).image_base
    columns = []
    for offset in range(0, stride, 8):
        targets = []
        for index in range(count):
            target = integer(image, hooks + index * stride + offset, 8) - base
            code = decode(image, target, 64, 5)
            if (
                not code
                or code[0].mnemonic != "jmp"
                or code[0].operands[0].type != 2
                or not 0 <= code[0].operands[0].imm < len(image)
            ):
                break
            targets.append(target)
        if len(targets) == count:
            columns.append(tuple(targets))
    column = unique(columns, "x64 API target column")
    result = {}
    for index, target in enumerate(column):
        if target in result:
            raise EnigmaFormatError("Duplicate x64 API forwarding target")
        result[target] = tuple(
            runtime_string(
                image, integer(image, names + index * 16 + field * 8, 8) - base
            )
            for field in range(2)
        )
    return result


def engine_rva(pe: PEImage, loader: bytes) -> int:
    size = PEImage.parse(loader).size_of_image
    return unique(
        (
            section.virtual_address
            for section in pe.sections
            if section.virtual_size == size
        ),
        "runtime section mapping",
    )


def native_fields(image: bytes, copies: tuple[tuple[int, int], ...]) -> tuple[int, int]:
    pe = PEImage.parse(image)
    data, entry = copies[:2]
    optional = integer(image, 0x3C) + 24
    descriptor = integer(image, optional + 104)
    protect = set()
    while descriptor and any(take(image, descriptor, 20)):
        names = integer(image, descriptor) or integer(image, descriptor + 16)
        iat = integer(image, descriptor + 16)
        index = 0
        while name := integer(image, names + index * 4):
            if name < 0x80000000 and image[name + 2 : name + 17] == b"VirtualProtect\0":
                protect.add(iat + index * 4)
            index += 1
        descriptor += 20

    def is_protect(target):
        seen = set()
        while target not in seen and 0 <= target < len(image):
            seen.add(target)
            instruction = decode(image, target, 32, 15)[0]
            if instruction.mnemonic != "jmp":
                return False
            operand = instruction.operands[0]
            if operand.type == 2:
                target = operand.imm
            elif operand.type == 3 and not operand.mem.base and not operand.mem.index:
                slot = operand.mem.disp - pe.image_base
                if slot in protect:
                    return True
                if not 0 <= slot <= len(image) - 4:
                    return False
                target = integer(image, slot) - pe.image_base
            else:
                return False
        return False

    def body(at, extent):
        instructions = decode(image, at, 32, extent)
        end = next(
            (
                index + 1
                for index, instruction in enumerate(instructions)
                if instruction.mnemonic == "ret"
            ),
            0,
        )
        return instructions[:end]

    tls = []
    relocations = []
    for section in pe.sections:
        if not section.characteristics & 0x20000000:
            continue
        raw = take(image, section.virtual_address, section.virtual_size)
        for offset, byte in enumerate(raw):
            if byte != 0x53:
                continue
            at = section.virtual_address + offset
            instructions = body(at, 512)
            if len(instructions) < 8:
                continue
            first = instructions[:8]
            if (
                first[1].mnemonic == "add"
                and reg(first[1], 0, "esp")
                and literal(first[1], 1, -8)
                and first[2].mnemonic == "mov"
                and reg(first[2], 0, "ebx")
                and reg(first[2], 1, "eax")
                and first[3].mnemonic == "cmp"
                and first[3].operands[0].type == 3
            ):
                field = first[3].operands[0].mem.disp
                if (
                    not entry[0] <= field <= entry[0] + entry[1] - 8
                    or not memory(first[3], 0, "ebx", field)
                    or not literal(first[3], 1, 0)
                    or first[4].mnemonic != "je"
                    or first[5].mnemonic != "cmp"
                    or not memory(first[5], 0, "ebx", field + 4)
                    or not literal(first[5], 1, 0)
                    or first[6].mnemonic != "je"
                    or first[4].operands[0].imm != first[6].operands[0].imm
                ):
                    continue
                calls = [
                    instruction
                    for instruction in instructions
                    if instruction.mnemonic == "call"
                ]
                copies_found = sum(
                    load(a, "eax", "ebx", a.operands[1].mem.disp)
                    and a.operands[1].mem.disp < entry[0]
                    and b.mnemonic == "mov"
                    and reg(b, 0, "edx")
                    and reg(b, 1, "eax")
                    and add(c, "edx", "ebx", field + 4)
                    and load(d, "edx", "edx", 0)
                    and add(e, "eax", "ebx", field)
                    and f.mnemonic == "mov"
                    and memory(f, 0, "eax", 0)
                    and reg(f, 1, "edx")
                    for a, b, c, d, e, f in zip(
                        instructions,
                        instructions[1:],
                        instructions[2:],
                        instructions[3:],
                        instructions[4:],
                        instructions[5:],
                    )
                    if a.mnemonic == "mov" and a.operands[1].type == 3
                )
                if (
                    copies_found == 1
                    and len(calls) == 4
                    and all(
                        call.operands[0].type == 2 and is_protect(call.operands[0].imm)
                        for call in calls
                    )
                ):
                    tls.append(field)
            elif (
                first[1].mnemonic == "push"
                and reg(first[1], 0, "esi")
                and first[2].mnemonic == "mov"
                and reg(first[2], 0, "esi")
                and memory(first[2], 1, "", first[2].operands[1].mem.disp)
                and load(first[3], "eax", "esi", 0)
                and first[4].mnemonic == "cmp"
                and first[4].operands[0].type == 3
            ):
                field = first[4].operands[0].mem.disp - 4
                if (
                    not data[0] <= field <= data[0] + data[1] - 12
                    or not memory(first[4], 0, "eax", field + 4)
                    or not literal(first[4], 1, 0)
                    or first[5].mnemonic != "je"
                    or not load(first[6], "eax", "esi", 0)
                    or not load(first[7], "eax", "eax", field + 8)
                ):
                    continue
                calls = [
                    instruction
                    for instruction in instructions
                    if instruction.mnemonic == "call"
                    and instruction.operands[0].type == 2
                ]
                if not calls:
                    continue
                apply = body(calls[-1].operands[0].imm, 768)
                entries = any(
                    item.mnemonic == "mov"
                    and reg(item, 0, "bx")
                    and item.operands[1].type == 3
                    and item.operands[1].mem.scale == 2
                    and item.operands[1].mem.disp == 8
                    for item in apply
                )
                mask = any(
                    item.mnemonic == "and"
                    and reg(item, 0, "bx")
                    and literal(item, 1, 0xFFF)
                    for item in apply
                )
                kind = any(
                    a.mnemonic == "shr"
                    and reg(a, 0, "ebx")
                    and literal(a, 1, 12)
                    and b.mnemonic == "and"
                    and reg(b, 0, "ebx")
                    and literal(b, 1, 15)
                    and c.mnemonic == "sub"
                    and reg(c, 0, "ebx")
                    and literal(c, 1, 3)
                    for a, b, c in zip(apply, apply[1:], apply[2:])
                )
                fixup = any(
                    item.mnemonic == "add"
                    and memory(item, 0, "esi", 0)
                    and reg(item, 1, "ebx")
                    for item in apply
                )
                source = any(
                    load(a, "eax", "eax", field)
                    and load(b, "edx", "esi", 0)
                    and add(c, "eax", "edx", data[0])
                    and load(d, "edx", "esi", 0)
                    and e.mnemonic == "add"
                    and reg(e, 0, "eax")
                    and e.operands[1].type == 3
                    and e.operands[1].mem.disp < data[0]
                    for a, b, c, d, e in zip(
                        instructions,
                        instructions[1:],
                        instructions[2:],
                        instructions[3:],
                        instructions[4:],
                    )
                )
                if entries and mask and kind and fixup and source:
                    relocations.append(field)
    return unique(tls, "TLS index transfer"), unique(relocations, "relocation consumer")


def derive_layout(image: bytes, runtime: RuntimeRecords) -> EnigmaLayout:
    if runtime.bitness == 64:
        copies = _copy_groups(image, runtime)
        if tuple(size for _, size in copies) != (0xC4, 0xA0, 8, 0xF4F8):
            return EnigmaLayout(copies)
        data, entry = copies[0][0], copies[1][0]
        return EnigmaLayout(
            copies,
            data=data,
            entry=entry,
            tls=entry + 0x88,
            relocations=data + 0x58,
            machine_suffix=wide_suffix(runtime),
            trampoline=0,
        )
    tokens = Tokens(image, runtime)
    try:
        copies = tokens.projection()
    except EnigmaFormatError:
        copies = _copy_groups(image, runtime)
    try:
        _, trampoline = bootstrap(image, runtime)
        suffix = tokens.suffix()
        tls, relocations = native_fields(image, copies)
    except EnigmaFormatError:
        return EnigmaLayout(copies)
    data, entry = copies[0][0], copies[1][0]
    cipher = tokens.entry_cipher(data, entry, entry + copies[1][1])
    return EnigmaLayout(
        copies,
        data=data,
        entry=entry,
        tls=tls,
        relocations=relocations,
        machine_suffix=suffix,
        trampoline=trampoline,
        entry_cipher=cipher,
    )
