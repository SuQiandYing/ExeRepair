"""Static x86/x64 execution with explicit private memory and guest effects."""

from __future__ import annotations

from dataclasses import dataclass, field
from time import monotonic

from .enigma import EnigmaFormatError
from .enigma_expr import Expressions, Facts, Value, calculate
from .enigma_static import _ALIASES, decoder


REGISTERS = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi") + tuple(
    f"r{i}" for i in range(8, 16)
)
ARITHMETIC_FLAGS = 0x8D5
FLAG_BITS = {"c": 0, "p": 2, "a": 4, "z": 6, "s": 7, "d": 10, "o": 11}


def divide(
    high: int, low: int, divisor: int, width: int, signed: bool
) -> tuple[int, int]:
    mask = (1 << width) - 1
    dividend = ((high & mask) << width) | (low & mask)
    divisor &= mask
    if signed:
        if dividend & (1 << (width * 2 - 1)):
            dividend -= 1 << (width * 2)
        if divisor & (1 << (width - 1)):
            divisor -= 1 << width
    if divisor == 0:
        raise EnigmaFormatError("Static division by zero")
    quotient = abs(dividend) // abs(divisor)
    if (dividend < 0) != (divisor < 0):
        quotient = -quotient
    limit = 1 << (width - 1) if signed else 1 << width
    if not (-limit if signed else 0) <= quotient < limit:
        raise EnigmaFormatError("Static division quotient overflows its register")
    return quotient & mask, (dividend - quotient * divisor) & mask


class Budget:
    def __init__(self, seconds: float = 180) -> None:
        if not 0 < seconds <= 3600:
            raise EnigmaFormatError(
                "Analysis timeout must be between 1 and 3600 seconds"
            )
        self.deadline = monotonic() + seconds

    def check(self, stage: str) -> None:
        if monotonic() >= self.deadline:
            raise EnigmaFormatError(f"Static analysis timed out during {stage}")


class CodeImage:
    def __init__(self, width: int) -> None:
        self.width = width
        self.regions: list[tuple[int, bytes]] = []
        self.code = decoder(width)
        self.instructions: dict[int, object] = {}

    def map(self, address: int, data: bytes) -> None:
        self.regions.append((address, bytes(data)))
        self.instructions = {
            at: value
            for at, value in self.instructions.items()
            if not address - 15 < at < address + len(data)
        }

    def bytes(self, address: int, size: int) -> bytes | None:
        for start, data in reversed(self.regions):
            offset = address - start
            if 0 <= offset and offset + size <= len(data):
                return data[offset : offset + size]
        return None

    def instruction(self, address: int):
        found = self.instructions.get(address)
        if found is not None:
            return found
        data = None
        for start, region in reversed(self.regions):
            if start <= address < start + len(region):
                data = region[address - start : address - start + 15]
                break
        instruction = (
            None
            if data is None
            else next(iter(self.code.disasm(data, address, count=1)), None)
        )
        if instruction is None:
            raise EnigmaFormatError(f"Invalid static instruction at 0x{address:x}")
        self.instructions[address] = instruction
        return instruction


@dataclass(slots=True)
class State:
    pc: int
    registers: list[Value]
    flags: Value
    memory: dict[int, Value] = field(default_factory=dict)
    words: dict[tuple[int, int], Value] = field(default_factory=dict)
    effects: list[tuple] = field(default_factory=list)
    epoch: int = 0
    active: bool = False
    step: int = 0
    guest_sp: int | None = None
    retired: int = 0
    guest_memory: dict[tuple[int, int, str], Value] = field(default_factory=dict)
    guest_values: dict[tuple[int, int, str], Facts] = field(default_factory=dict)

    def clone(self) -> State:
        return State(
            self.pc,
            self.registers.copy(),
            self.flags,
            self.memory.copy(),
            self.words.copy(),
            self.effects.copy(),
            self.epoch,
            self.active,
            self.step,
            self.guest_sp,
            self.retired,
            self.guest_memory.copy(),
            self.guest_values.copy(),
        )


@dataclass(frozen=True, slots=True)
class Branch:
    condition: Value
    target: int
    following: int
    tested: int | None = None
    zero_when_taken: bool | None = None


@dataclass(frozen=True, slots=True)
class Transfer:
    target: Value
    call: bool = False


class CPU:
    def __init__(
        self,
        image: CodeImage,
        expressions: Expressions,
        *,
        stack: int,
        private: tuple[tuple[int, int], ...] = (),
        fixed_header: dict[int, int] | None = None,
    ) -> None:
        self.image = image
        self.expressions = expressions
        self.width = expressions.width
        self.size = self.width // 8
        self.mask = (1 << self.width) - 1
        self.stack = stack
        self.private = private
        self.fixed_header = fixed_header or {}

    def constant(self, value: int, width: int | None = None) -> Value:
        width = self.width if width is None else width
        return Value(self.expressions.const(value, width), Facts.const(value, width))

    def unknown(self) -> Value:
        return Value(self.expressions.unknown())

    def initial(self, pc: int) -> State:
        registers = [
            Value(self.expressions.input(index))
            for index in range(16 if self.width == 64 else 8)
        ]
        registers[4] = Value(registers[4].expr, Facts.const(self.stack, self.width))
        flags = Value(self.expressions.input(len(registers)), Facts(2, 0xFFFFF32A))
        return State(pc, registers, flags)

    def required(self, value: Value, description: str) -> int:
        result = value.get(self.expressions)
        if result is None:
            raise EnigmaFormatError(f"Unproven static value: {description}")
        return result

    def resize(self, value: Value, width: int, *, signed: bool = False) -> Value:
        old = self.expressions.node(value.expr).width
        if old >= width:
            return Value(
                self.expressions.extract(value.expr, 0, width),
                value.facts.extract(0, width),
            )
        node = self.expressions.extend(value.expr, width, signed)
        known = value.facts.known
        bits = value.facts.bits
        high = ((1 << width) - 1) ^ ((1 << old) - 1)
        if not signed or known & (1 << (old - 1)):
            known |= high
            if signed and bits & (1 << (old - 1)):
                bits |= high
        choices = None
        if value.facts.choices is not None:
            choices = tuple(
                sorted(
                    {
                        v - (1 << old) if signed and v & (1 << (old - 1)) else v
                        for v in value.facts.choices
                    }
                )
            )
            choices = tuple(v & ((1 << width) - 1) for v in choices)
        return Value(node, Facts(bits & known, known, choices))

    def extract(self, value: Value, offset: int, width: int) -> Value:
        return Value(
            self.expressions.extract(value.expr, offset, width),
            value.facts.extract(offset, width),
        )

    def operation(self, op: str, a: Value, b: Value, width: int) -> Value:
        a, b = self.resize(a, width), self.resize(b, width)
        expr = self.expressions.binary(op, a.expr, b.expr, width)
        facts = a.facts.binary(op, b.facts, width)
        literal = self.expressions.literal(expr)
        if literal is not None:
            facts = Facts.const(literal, width)
        return Value(expr, facts)

    def unary(self, op: str, value: Value, width: int) -> Value:
        value = self.resize(value, width)
        expr = self.expressions.unary(op, value.expr, width)
        numeric = value.get(self.expressions)
        if numeric is not None:
            facts = Facts.const(calculate(op, numeric, 0, width), width)
        elif op == "not":
            facts = Facts(~value.facts.bits & value.facts.known, value.facts.known)
        elif op == "bswap":
            facts = Facts(
                calculate(op, value.facts.bits, 0, width),
                calculate(op, value.facts.known, 0, width),
            )
        else:
            facts = Facts()
        return Value(expr, facts)

    def reg(self, state: State, name: str) -> Value:
        if name in ("rip", "eip"):
            return self.constant(state.pc)
        root, width, offset = _ALIASES.get(name, (None, 0, 0))
        if root is None or root not in REGISTERS[: len(state.registers)]:
            raise EnigmaFormatError(f"Unsupported static register {name}")
        return self.extract(
            state.registers[REGISTERS.index(root)], offset, min(width, self.width)
        )

    def set_reg(self, state: State, name: str, value: Value) -> None:
        root, width, offset = _ALIASES[name]
        index = REGISTERS.index(root)
        width = min(width, self.width)
        value = self.resize(value, width)
        if width >= 32:
            state.registers[index] = self.resize(value, self.width)
            return
        old = state.registers[index]
        mask = ((1 << width) - 1) << offset
        bits = (old.facts.bits & ~mask) | (value.facts.bits << offset)
        known = (old.facts.known & ~mask) | (value.facts.known << offset)
        state.registers[index] = Value(
            self.expressions.insert(old.expr, value.expr, offset, width),
            Facts(bits & known, known),
        )

    def address(self, state: State, instruction, operand) -> Value:
        memory = operand.mem
        result = self.constant(memory.disp)
        if memory.base:
            name = instruction.reg_name(memory.base)
            base = (
                self.constant(instruction.address + instruction.size)
                if name in ("rip", "eip")
                else self.reg(state, name)
            )
            result = self.operation("add", base, result, self.width)
        if memory.index:
            index = self.reg(state, instruction.reg_name(memory.index))
            index = self.operation(
                "mul", index, self.constant(memory.scale), self.width
            )
            result = self.operation("add", result, index, self.width)
        return result

    def is_private(self, address: int) -> bool:
        return any(start <= address < end for start, end in self.private)

    def read(self, state: State, address: Value, size: int, segment: str = "") -> Value:
        numeric = address.get(self.expressions)
        if (
            numeric is not None
            and not segment
            and all(numeric + index in self.fixed_header for index in range(size))
        ):
            return self.constant(
                sum(
                    self.fixed_header[numeric + index] << (index * 8)
                    for index in range(size)
                ),
                size * 8,
            )
        guest = self.expressions.is_guest(address.expr) or segment in ("fs", "gs")
        if numeric is not None and not guest:
            exact = state.words.get((numeric, size))
            if exact is not None:
                return exact
            values = []
            for index in range(size):
                at = numeric + index
                value = state.memory.get(at)
                if value is None:
                    raw = self.image.bytes(at, 1)
                    if raw is not None:
                        value = self.constant(raw[0], 8)
                    elif state.active and self.is_private(at):
                        if at < state.retired:
                            raise EnigmaFormatError(
                                f"Read of retired VM stack at 0x{at:x}"
                            )
                        raise EnigmaFormatError(
                            f"Uninitialized private VM byte at 0x{at:x}"
                        )
                    elif not state.active and self.is_private(at):
                        value = self.extract(self.unknown(), 0, 8)
                    else:
                        break
                values.append(value)
            if len(values) == size:
                expr = self.expressions.concat(tuple(value.expr for value in values))
                facts = Facts(
                    sum(
                        value.facts.bits << (index * 8)
                        for index, value in enumerate(values)
                    ),
                    sum(
                        value.facts.known << (index * 8)
                        for index, value in enumerate(values)
                    ),
                )
                result = Value(expr, facts)
                if size > 1:
                    state.words[numeric, size] = result
                return result
        key = address.expr, size, segment
        cached = state.guest_memory.get(key)
        if cached is not None:
            return cached
        expr = self.expressions.intern(
            "load", size * 8, address.expr, segment, state.epoch
        )
        state.effects.append(("read", expr))
        result = Value(expr, state.guest_values.get(key, Facts()))
        state.guest_memory[key] = result
        return result

    def write(
        self, state: State, address: Value, size: int, value: Value, segment: str = ""
    ) -> None:
        numeric = address.get(self.expressions)
        value = self.resize(value, size * 8)
        guest = self.expressions.is_guest(address.expr) or segment in ("fs", "gs")
        if (
            numeric is not None
            and not guest
            and (not state.active or self.is_private(numeric))
        ):
            state.words = {
                (at, width): old
                for (at, width), old in state.words.items()
                if not at < numeric + size or not numeric < at + width
            }
            for index in range(size):
                state.memory[numeric + index] = self.extract(value, index * 8, 8)
            state.words[numeric, size] = value
        else:
            state.effects.append(("store", address.expr, value.expr, size, segment))
            state.epoch += 1
            state.guest_memory.clear()
            state.guest_values.clear()
            key = address.expr, size, segment
            state.guest_memory[key] = value
            state.guest_values[key] = value.facts

    def operand(self, state: State, instruction, operand) -> Value:
        if operand.type == 1:
            return self.reg(state, instruction.reg_name(operand.reg))
        if operand.type == 2:
            return self.constant(operand.imm, operand.size * 8)
        if operand.type == 3:
            segment = (
                instruction.reg_name(operand.mem.segment) if operand.mem.segment else ""
            )
            return self.read(
                state, self.address(state, instruction, operand), operand.size, segment
            )
        raise EnigmaFormatError("Unsupported static operand")

    def store(self, state: State, instruction, operand, value: Value) -> None:
        if operand.type == 1:
            self.set_reg(state, instruction.reg_name(operand.reg), value)
        elif operand.type == 3:
            segment = (
                instruction.reg_name(operand.mem.segment) if operand.mem.segment else ""
            )
            self.write(
                state,
                self.address(state, instruction, operand),
                operand.size,
                value,
                segment,
            )
        else:
            raise EnigmaFormatError("Unsupported static destination")

    def push(self, state: State, value: Value, size: int | None = None) -> None:
        size = self.size if size is None else size
        state.registers[4] = self.operation(
            "sub", state.registers[4], self.constant(size), self.width
        )
        self.write(state, state.registers[4], size, value)

    def pop(self, state: State, size: int | None = None) -> Value:
        size = self.size if size is None else size
        value = self.read(state, state.registers[4], size)
        state.registers[4] = self.operation(
            "add", state.registers[4], self.constant(size), self.width
        )
        return value

    def flags(
        self, state: State, op: str, a: Value, b: Value, result: Value, width: int
    ) -> None:
        previous = state.flags
        expr = self.expressions.intern(
            "flags", self.width, op, a.expr, b.expr, previous.expr, result.expr, width
        )
        bits = previous.facts.bits & ~ARITHMETIC_FLAGS
        known = previous.facts.known & ~ARITHMETIC_FLAGS
        av, bv, rv = (
            a.get(self.expressions),
            b.get(self.expressions),
            result.get(self.expressions),
        )
        values: dict[str, bool | None] = {
            name: None for name in ("c", "p", "a", "z", "s", "o")
        }
        mask, sign = (1 << width) - 1, 1 << (width - 1)
        if result.facts.known & sign:
            values["s"] = bool(result.facts.bits & sign)
        if result.facts.known & 255 == 255:
            values["p"] = (result.facts.bits & 255).bit_count() % 2 == 0
        if result.facts.bits & result.facts.known:
            values["z"] = False
        elif rv is not None:
            values["z"] = rv == 0
        if op in ("and", "or", "xor", "test"):
            values.update(c=False, o=False)
        elif av is not None and bv is not None and rv is not None:
            if op in ("add", "adc", "inc"):
                carry = bit(previous.facts, "c") if op == "adc" else 0
                if carry is not None:
                    values["c"] = av + bv + carry > mask
                values["o"] = bool(~(av ^ bv) & (av ^ rv) & sign)
                values["a"] = bool((av ^ bv ^ rv) & 16)
            elif op in ("sub", "sbb", "cmp", "dec", "neg"):
                carry = bit(previous.facts, "c") if op == "sbb" else 0
                if carry is not None:
                    values["c"] = av < bv + carry
                values["o"] = bool((av ^ bv) & (av ^ rv) & sign)
                values["a"] = bool((av ^ bv ^ rv) & 16)
            elif op in ("shl", "shr", "sar", "rol", "ror"):
                count = bv & (63 if width == 64 else 31)
                if op in ("rol", "ror"):
                    count %= width
                if not count:
                    state.flags = previous
                    return
                if op in ("rol", "ror"):
                    values = {name: bit(previous.facts, name) for name in values}
                    values["c"] = bool(rv & (1 if op == "rol" else sign))
                    values["o"] = (
                        bool(
                            ((rv >> (width - 1)) & 1)
                            ^ (
                                int(values["c"])
                                if op == "rol"
                                else (rv >> (width - 2)) & 1
                            )
                        )
                        if count == 1
                        else None
                    )
                else:
                    values["c"] = (
                        bool(av & (1 << (width - count if op == "shl" else count - 1)))
                        if count <= width
                        else None
                    )
                    values["o"] = (
                        (
                            bool(rv & sign) != values["c"]
                            if op == "shl"
                            else bool(av & sign)
                            if op == "shr"
                            else False
                        )
                        if count == 1
                        else None
                    )
            elif op in ("imul", "mul"):
                if op == "mul":
                    overflow = av * bv > mask
                else:
                    signed_a = av - (1 << width) if av & sign else av
                    signed_b = bv - (1 << width) if bv & sign else bv
                    overflow = not -sign <= signed_a * signed_b < sign
                values = {name: None for name in values}
                values.update(c=overflow, o=overflow)
        if op in ("inc", "dec"):
            values["c"] = bit(previous.facts, "c")
        for name, value in values.items():
            if value is not None:
                at = FLAG_BITS[name]
                known |= 1 << at
                bits |= int(value) << at
        state.flags = Value(expr, Facts(bits & known, known))

    def condition(self, state: State, suffix: str) -> Value:
        suffix = {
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
        }.get(suffix, suffix)
        flags = {name: bit(state.flags.facts, name) for name in FLAG_BITS}
        if suffix in flags:
            result = flags[suffix]
        elif suffix.startswith("n") and suffix[1:] in flags:
            value = flags[suffix[1:]]
            result = None if value is None else not value
        elif suffix in ("a", "be"):
            result = (
                True
                if flags["c"] is True or flags["z"] is True
                else False
                if flags["c"] is False and flags["z"] is False
                else None
            )
            if suffix == "a" and result is not None:
                result = not result
        elif suffix in ("l", "ge", "g", "le"):
            result = (
                flags["s"] != flags["o"]
                if flags["s"] is not None and flags["o"] is not None
                else None
            )
            if suffix in ("g", "le"):
                result = (
                    True
                    if result is True or flags["z"] is True
                    else False
                    if result is False and flags["z"] is False
                    else None
                )
            if suffix in ("ge", "g") and result is not None:
                result = not result
        else:
            raise EnigmaFormatError(f"Unsupported static condition {suffix}")
        expr = self.expressions.intern("condition", 1, suffix, state.flags.expr)
        return Value(expr, Facts() if result is None else Facts.const(int(result), 1))

    def refine(self, state: State, branch: Branch, taken: bool) -> bool:
        if branch.tested is None or branch.zero_when_taken is None:
            return True
        zero = branch.zero_when_taken == taken
        tested_width = self.expressions.node(branch.tested).width
        for index, value in enumerate(state.registers):
            if self.expressions.extract(value.expr, 0, tested_width) == branch.tested:
                facts = value.facts.extract(0, tested_width).assume_zero(
                    zero, tested_width
                )
                if facts is None:
                    return False
                high = self.mask ^ ((1 << tested_width) - 1)
                state.registers[index] = Value(
                    value.expr,
                    Facts(
                        facts.bits | (value.facts.bits & high),
                        facts.known | (value.facts.known & high),
                        facts.choices if tested_width == self.width else None,
                    ),
                )
        for (address, size), value in list(state.words.items()):
            if value.expr == branch.tested:
                facts = value.facts.assume_zero(zero, size * 8)
                if facts is None:
                    return False
                self.write(
                    state, self.constant(address), size, Value(value.expr, facts)
                )
        return True

    def step(self, state: State, instruction) -> Branch | Transfer | None:
        name = instruction.mnemonic
        operands = instruction.operands
        following = instruction.address + instruction.size
        state.pc = following
        if name in ("nop", "endbr32", "endbr64"):
            return None
        if name == "lea":
            self.store(
                state,
                instruction,
                operands[0],
                self.address(state, instruction, operands[1]),
            )
            return None
        if name in ("mov", "movabs", "movzx", "movsx", "movsxd"):
            value = self.operand(state, instruction, operands[1])
            self.store(
                state,
                instruction,
                operands[0],
                self.resize(
                    value, operands[0].size * 8, signed=name in ("movsx", "movsxd")
                ),
            )
        elif name == "xchg":
            a, b = (self.operand(state, instruction, operand) for operand in operands)
            addresses = [
                self.address(state, instruction, operand) if operand.type == 3 else None
                for operand in operands
            ]
            for operand, address, value in zip(operands, addresses, (b, a)):
                if address is not None:
                    segment = (
                        instruction.reg_name(operand.mem.segment)
                        if operand.mem.segment
                        else ""
                    )
                    self.write(state, address, operand.size, value, segment)
                else:
                    self.store(state, instruction, operand, value)
        elif name == "push":
            self.push(
                state,
                self.operand(state, instruction, operands[0]),
                2 if operands[0].size == 2 else self.size,
            )
        elif name == "pop":
            value = self.pop(state, operands[0].size)
            self.store(state, instruction, operands[0], value)
        elif name in ("pushal", "pushad"):
            saved = state.registers[4]
            for index in range(8):
                self.push(state, saved if index == 4 else state.registers[index], 4)
        elif name in ("popal", "popad"):
            for index in range(7, -1, -1):
                value = self.pop(state, 4)
                if index != 4:
                    state.registers[index] = value
        elif name in ("pushfd", "pushfq", "pushf"):
            self.push(state, state.flags, 2 if name == "pushf" else self.size)
        elif name in ("popfd", "popfq", "popf"):
            value = self.pop(state, 2 if name == "popf" else self.size)
            if name == "popf":
                state.flags = Value(
                    self.expressions.insert(state.flags.expr, value.expr, 0, 16),
                    Facts(
                        (state.flags.facts.bits & ~0xFFFF) | value.facts.bits,
                        (state.flags.facts.known & ~0xFFFF) | value.facts.known,
                    ),
                )
            else:
                state.flags = self.resize(value, self.width)
        elif name == "leave":
            state.registers[4] = state.registers[5]
            state.registers[5] = self.pop(state)
        elif name in ("clc", "stc", "cmc", "cld", "std"):
            which = "d" if name in ("cld", "std") else "c"
            value = self.extract(state.flags, FLAG_BITS[which], 1)
            value = (
                self.operation("xor", value, self.constant(1, 1), 1)
                if name == "cmc"
                else self.constant(int(name in ("stc", "std")), 1)
            )
            mask = 1 << FLAG_BITS[which]
            state.flags = Value(
                self.expressions.insert(
                    state.flags.expr, value.expr, FLAG_BITS[which], 1
                ),
                Facts(
                    (state.flags.facts.bits & ~mask)
                    | (value.facts.bits << FLAG_BITS[which]),
                    (state.flags.facts.known & ~mask)
                    | (value.facts.known << FLAG_BITS[which]),
                ),
            )
        elif name in ("cbw", "cwde", "cdqe"):
            source, dest = {
                "cbw": ("al", "ax"),
                "cwde": ("ax", "eax"),
                "cdqe": ("eax", "rax"),
            }[name]
            self.set_reg(
                state,
                dest,
                self.resize(self.reg(state, source), _ALIASES[dest][1], signed=True),
            )
        elif name in ("cwd", "cdq", "cqo"):
            size = {"cwd": 16, "cdq": 32, "cqo": 64}[name]
            value = self.extract(state.registers[0], 0, size)
            value = self.operation("sar", value, self.constant(size - 1, size), size)
            self.set_reg(state, {16: "dx", 32: "edx", 64: "rdx"}[size], value)
        elif name in ("jmp", "call", "ret"):
            if name == "ret":
                target = self.pop(state)
                if operands:
                    state.registers[4] = self.operation(
                        "add",
                        state.registers[4],
                        self.operand(state, instruction, operands[0]),
                        self.width,
                    )
            else:
                target = self.operand(state, instruction, operands[0])
                if name == "call":
                    self.push(state, self.constant(following))
            numeric = target.get(self.expressions)
            if numeric is None:
                return Transfer(target, name == "call")
            state.pc = numeric
            return Transfer(target, name == "call")
        elif name.startswith("j") or name.startswith("loop"):
            if name in ("jecxz", "jrcxz", "jcxz") or name.startswith("loop"):
                counter = (
                    {2: "cx", 4: "ecx", 8: "rcx"}[instruction.addr_size]
                    if name.startswith("loop")
                    else {"jecxz": "ecx", "jrcxz": "rcx", "jcxz": "cx"}[name]
                )
                value = self.reg(state, counter)
                if name.startswith("loop"):
                    value = self.operation(
                        "sub",
                        value,
                        self.constant(1),
                        self.expressions.node(value.expr).width,
                    )
                    self.set_reg(state, counter, value)
                numeric = value.get(self.expressions)
                flags = state.flags
                self.flags(
                    state,
                    "test",
                    value,
                    value,
                    value,
                    self.expressions.node(value.expr).width,
                )
                condition = self.condition(
                    state, "nz" if name.startswith("loop") else "z"
                )
                state.flags = flags
                if numeric is not None:
                    condition = self.constant(
                        int(numeric != 0 if name.startswith("loop") else numeric == 0),
                        1,
                    )
                if name in ("loope", "loopne"):
                    condition = self.operation(
                        "and",
                        condition,
                        self.condition(state, "z" if name == "loope" else "nz"),
                        1,
                    )
            else:
                condition = self.condition(state, name[1:])
            numeric = condition.get(self.expressions)
            target = self.required(
                self.operand(state, instruction, operands[0]), "conditional target"
            )
            if numeric is not None:
                state.pc = target if numeric else following
                return None
            tested = None
            zero_when_taken = None
            flag_node = self.expressions.node(state.flags.expr)
            if name in ("je", "jz", "jne", "jnz") and flag_node.op == "flags":
                op, a, b = flag_node.args[:3]
                if op in ("and", "test") and a == b:
                    tested = a
                elif op in ("sub", "cmp") and self.expressions.literal(b) == 0:
                    tested = a
                zero_when_taken = name in ("je", "jz")
            return Branch(condition, target, following, tested, zero_when_taken)
        elif name.startswith("set") or name.startswith("cmov"):
            condition = self.condition(
                state, name[3:] if name.startswith("set") else name[4:]
            )
            if name.startswith("set"):
                self.store(state, instruction, operands[0], self.resize(condition, 8))
            else:
                old = self.operand(state, instruction, operands[0])
                value = self.operand(state, instruction, operands[1])
                numeric = condition.get(self.expressions)
                result = (
                    value
                    if numeric
                    else old
                    if numeric == 0
                    else Value(
                        self.expressions.intern(
                            "select",
                            operands[0].size * 8,
                            condition.expr,
                            value.expr,
                            old.expr,
                        ),
                        old.facts.join(value.facts, operands[0].size * 8),
                    )
                )
                self.store(state, instruction, operands[0], result)
        elif name in ("not", "neg", "bswap", "inc", "dec"):
            width = operands[0].size * 8
            a = self.operand(state, instruction, operands[0])
            if name in ("inc", "dec"):
                b = self.constant(1, width)
                result = self.operation("add" if name == "inc" else "sub", a, b, width)
            else:
                b = a
                result = self.unary(name, a, width)
            self.store(state, instruction, operands[0], result)
            if name not in ("not", "bswap"):
                self.flags(
                    state,
                    name,
                    self.constant(0, width) if name == "neg" else a,
                    b,
                    result,
                    width,
                )
        elif name in ("div", "idiv"):
            width = operands[0].size * 8
            low = self.reg(state, {8: "al", 16: "ax", 32: "eax", 64: "rax"}[width])
            high = self.reg(state, {8: "ah", 16: "dx", 32: "edx", 64: "rdx"}[width])
            divisor = self.operand(state, instruction, operands[0])
            numeric = tuple(
                value.get(self.expressions) for value in (high, low, divisor)
            )
            if all(value is not None for value in numeric):
                quotient, remainder = (
                    self.constant(value, width)
                    for value in divide(*numeric, width, name == "idiv")
                )
            else:
                quotient, remainder = (
                    Value(
                        self.expressions.intern(
                            "divide",
                            width,
                            high.expr,
                            low.expr,
                            divisor.expr,
                            name == "idiv",
                            remaining,
                        )
                    )
                    for remaining in (False, True)
                )
            self.set_reg(
                state, {8: "al", 16: "ax", 32: "eax", 64: "rax"}[width], quotient
            )
            self.set_reg(
                state, {8: "ah", 16: "dx", 32: "edx", 64: "rdx"}[width], remainder
            )
            preserved = self.operation(
                "and", state.flags, self.constant(~ARITHMETIC_FLAGS), self.width
            )
            undefined = self.operation(
                "and", self.unknown(), self.constant(ARITHMETIC_FLAGS), self.width
            )
            state.flags = self.operation("or", preserved, undefined, self.width)
        elif name in (
            "add",
            "adc",
            "sub",
            "sbb",
            "and",
            "or",
            "xor",
            "cmp",
            "test",
            "shl",
            "sal",
            "shr",
            "sar",
            "rol",
            "ror",
            "imul",
            "mul",
        ):
            width = operands[0].size * 8
            if name in ("mul", "imul") and len(operands) == 1:
                a = self.extract(state.registers[0], 0, width)
                b = self.operand(state, instruction, operands[0])
            else:
                a = self.operand(
                    state,
                    instruction,
                    operands[1] if len(operands) == 3 else operands[0],
                )
                b = self.operand(
                    state,
                    instruction,
                    operands[2] if len(operands) == 3 else operands[1],
                )
            op = {
                "cmp": "sub",
                "test": "and",
                "sal": "shl",
                "imul": "mul",
                "adc": "add",
                "sbb": "sub",
            }.get(name, name)
            result = self.operation(op, a, b, width)
            if name in ("adc", "sbb"):
                carry = self.resize(self.extract(state.flags, 0, 1), width)
                result = self.operation(op, result, carry, width)
            if name in ("mul", "imul") and len(operands) == 1:
                av, bv = a.get(self.expressions), b.get(self.expressions)
                if av is not None and bv is not None:
                    if name == "imul":
                        av = av - (1 << width) if av & (1 << (width - 1)) else av
                        bv = bv - (1 << width) if bv & (1 << (width - 1)) else bv
                    high = self.constant(av * bv >> width, width)
                else:
                    high = Value(
                        self.expressions.intern(
                            "mulhi_signed" if name == "imul" else "mulhi",
                            width,
                            a.expr,
                            b.expr,
                        )
                    )
                self.set_reg(
                    state, {8: "al", 16: "ax", 32: "eax", 64: "rax"}[width], result
                )
                self.set_reg(
                    state, {8: "ah", 16: "dx", 32: "edx", 64: "rdx"}[width], high
                )
            elif name not in ("cmp", "test"):
                self.store(state, instruction, operands[0], result)
            self.flags(
                state, name, self.resize(a, width), self.resize(b, width), result, width
            )
        elif name in ("stmxcsr", "fnstcw"):
            self.store(state, instruction, operands[0], self.unknown())
        else:
            raise EnigmaFormatError(
                f"Unsupported static instruction {name} at 0x{instruction.address:x}"
            )
        return None


def bit(facts: Facts, name: str) -> bool | None:
    mask = 1 << FLAG_BITS[name]
    return bool(facts.bits & mask) if facts.known & mask else None


def interpret(
    cpu: CPU, initial: State, stop: int, *, budget: Budget | None = None, observer=None
) -> list[State]:
    budget = budget or Budget()
    pending = [initial]
    results = []
    while pending:
        state = pending.pop()
        visited = set()
        while state.pc != stop:
            budget.check("instruction interpretation")
            if observer is not None and observer(state):
                results.append(state)
                break
            key = (
                state.pc,
                tuple(state.registers),
                state.flags,
                tuple(sorted(state.memory.items())),
            )
            if key in visited:
                raise EnigmaFormatError(f"Static internal loop at 0x{state.pc:x}")
            visited.add(key)
            instruction = cpu.image.instruction(state.pc)
            event = cpu.step(state, instruction)
            if isinstance(event, Branch):
                other = state.clone()
                if cpu.refine(other, event, True):
                    other.pc = event.target
                    pending.append(other)
                if not cpu.refine(state, event, False):
                    break
                state.pc = event.following
            elif (
                isinstance(event, Transfer)
                and event.target.get(cpu.expressions) is None
            ):
                raise EnigmaFormatError(
                    "Static callback transfer depends on an unknown input"
                )
        else:
            results.append(state)
    if not results:
        raise EnigmaFormatError("Static callback has no terminating path")
    return results
