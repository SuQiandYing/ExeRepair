"""Interned bit vectors and numeric facts used by static instruction analysis."""

from __future__ import annotations

from dataclasses import dataclass
from itertools import product


@dataclass(frozen=True, slots=True)
class Node:
    op: str
    width: int
    args: tuple


class Expressions:
    def __init__(self, width: int) -> None:
        self.width = width
        self.nodes: list[Node] = []
        self.cache: dict[Node, int] = {}
        self.serial = 0

    def node(self, value: int) -> Node:
        return self.nodes[value]

    def intern(self, op: str, width: int, *args) -> int:
        node = Node(op, width, tuple(args))
        found = self.cache.get(node)
        if found is None:
            found = len(self.nodes)
            self.nodes.append(node)
            self.cache[node] = found
        return found

    def const(self, value: int, width: int | None = None) -> int:
        width = self.width if width is None else width
        return self.intern("const", width, value & ((1 << width) - 1))

    def literal(self, value: int) -> int | None:
        node = self.node(value)
        return node.args[0] if node.op == "const" else None

    def input(self, index: int) -> int:
        return self.intern("input", self.width, index)

    def unknown(self) -> int:
        self.serial += 1
        return self.intern("unknown", self.width, self.serial)

    def extract(self, value: int, offset: int, width: int) -> int:
        node = self.node(value)
        if offset == 0 and width == node.width:
            return value
        if node.op == "const":
            return self.const(node.args[0] >> offset, width)
        if node.op == "extract":
            return self.extract(node.args[0], node.args[1] + offset, width)
        if node.op in ("zero", "sign"):
            source = node.args[0]
            old_width = self.node(source).width
            if offset + width <= old_width:
                return self.extract(source, offset, width)
            if node.op == "zero" and offset >= old_width:
                return self.const(0, width)
        if node.op == "insert":
            old, new, start, length = node.args
            if start <= offset and offset + width <= start + length:
                return self.extract(new, offset - start, width)
            if offset + width <= start or offset >= start + length:
                return self.extract(old, offset, width)
        if node.op == "concat":
            start = 0
            for child in node.args:
                length = self.node(child).width
                if start <= offset and offset + width <= start + length:
                    return self.extract(child, offset - start, width)
                start += length
        return self.intern("extract", width, value, offset)

    def extend(self, value: int, width: int, signed: bool = False) -> int:
        old = self.node(value).width
        if old >= width:
            return self.extract(value, 0, width)
        literal = self.literal(value)
        if literal is not None:
            if signed and literal & (1 << (old - 1)):
                literal -= 1 << old
            return self.const(literal, width)
        return self.intern("sign" if signed else "zero", width, value)

    def insert(self, old: int, new: int, offset: int, width: int) -> int:
        extent = self.node(old).width
        new = self.extract(new, 0, width)
        if offset == 0 and width == extent:
            return new
        if self.extract(old, offset, width) == new:
            return old
        a, b = self.literal(old), self.literal(new)
        if a is not None and b is not None:
            mask = ((1 << width) - 1) << offset
            return self.const((a & ~mask) | (b << offset), extent)
        node = self.node(old)
        if node.op == "insert" and node.args[2:] == (offset, width):
            old = node.args[0]
        return self.intern("insert", extent, old, new, offset, width)

    def concat(self, values: tuple[int, ...]) -> int:
        if len(values) == 1:
            return values[0]
        width = sum(self.node(value).width for value in values)
        literals = [self.literal(value) for value in values]
        if all(value is not None for value in literals):
            result = shift = 0
            for child, value in zip(values, literals):
                result |= value << shift
                shift += self.node(child).width
            return self.const(result, width)
        parts = [self.node(value) for value in values]
        if all(node.op == "extract" for node in parts):
            source = parts[0].args[0]
            offset = parts[0].args[1]
            cursor = offset
            for part in parts:
                if part.args != (source, cursor):
                    break
                cursor += part.width
            else:
                return self.extract(source, offset, width)
        return self.intern("concat", width, *values)

    def unary(self, op: str, value: int, width: int) -> int:
        value = self.extract(value, 0, width)
        literal = self.literal(value)
        if literal is not None:
            result = calculate(op, literal, 0, width)
            if result is not None:
                return self.const(result, width)
        node = self.node(value)
        if op == "not" and node.op == "not":
            return node.args[0]
        return self.intern(op, width, value)

    def binary(self, op: str, a: int, b: int, width: int) -> int:
        a = self.extract(a, 0, width)
        b = self.extend(b, width)
        left, right = self.literal(a), self.literal(b)
        if left is not None and right is not None:
            result = calculate(op, left, right, width)
            if result is not None:
                return self.const(result, width)
        mask = (1 << width) - 1
        if a == b:
            if op in ("xor", "sub"):
                return self.const(0, width)
            if op in ("and", "or"):
                return a
        if op in ("and", "mul") and (left == 0 or right == 0):
            return self.const(0, width)
        if op == "and" and (left == mask or right == mask):
            return b if left == mask else a
        if op == "or" and (left == mask or right == mask):
            return self.const(mask, width)
        if right == 0 and op in (
            "add",
            "sub",
            "or",
            "xor",
            "shl",
            "shr",
            "sar",
            "rol",
            "ror",
        ):
            return a
        if left == 0 and op in ("add", "or", "xor"):
            return b
        if op == "mul" and (left == 1 or right == 1):
            return b if left == 1 else a
        if op in ("add", "sub") and right is not None:
            node = self.node(a)
            if node.op == "guest":
                return self.intern(
                    "guest", width, self.binary(op, node.args[0], b, width)
                )
            if node.op in ("add", "sub"):
                before = self.literal(node.args[1])
                if before is not None:
                    delta = (before if node.op == "add" else -before) + (
                        right if op == "add" else -right
                    )
                    return self.binary(
                        "add", node.args[0], self.const(delta, width), width
                    )
        if op in ("add", "and", "or", "xor", "mul") and a > b:
            a, b = b, a
        return self.intern(op, width, a, b)

    def guest(self, value: int) -> int:
        if self.is_guest(value):
            return value
        return self.intern("guest", self.width, value)

    def is_guest(self, value: int) -> bool:
        node = self.node(value)
        if node.op in ("guest", "imagebase"):
            return True
        if node.op in ("add", "sub"):
            return any(self.is_guest(child) for child in node.args)
        return node.op in ("zero", "sign", "extract") and self.is_guest(node.args[0])

    def stack_offset(self, value: int) -> int | None:
        node = self.node(value)
        if node.op == "guest":
            return self.stack_offset(node.args[0])
        if node.op == "input" and node.args[0] == 4:
            return 0
        if node.op in ("add", "sub"):
            for base, delta in (
                (node.args[0], node.args[1]),
                (node.args[1], node.args[0]),
            ):
                offset = self.stack_offset(base)
                literal = self.literal(delta)
                if offset is not None and literal is not None:
                    return (offset + (literal if node.op == "add" else -literal)) & (
                        (1 << self.width) - 1
                    )
        return None

    def children(self, value: int) -> tuple[int, ...]:
        node = self.node(value)
        if node.op in (
            "const",
            "input",
            "cell",
            "unknown",
            "private",
            "function",
            "continuation",
            "bytecode",
            "runtime",
            "imagebase",
        ):
            return ()
        if node.op in (
            "extract",
            "load",
            "zero",
            "sign",
            "guest",
            "not",
            "neg",
            "bswap",
        ):
            return node.args[:1]
        if node.op == "insert":
            return node.args[:2]
        if node.op == "flags":
            return node.args[1:4]
        if node.op == "condition":
            return node.args[1:2]
        if node.op == "divide":
            return node.args[:3]
        return node.args


def calculate(op: str, a: int, b: int, width: int) -> int | None:
    mask = (1 << width) - 1
    count = b & (63 if width == 64 else 31)
    if op == "add":
        result = a + b
    elif op == "sub":
        result = a - b
    elif op == "and":
        result = a & b
    elif op == "or":
        result = a | b
    elif op == "xor":
        result = a ^ b
    elif op == "mul":
        result = a * b
    elif op == "shl":
        result = a << count
    elif op == "shr":
        result = a >> count
    elif op == "sar":
        signed = a - (1 << width) if a & (1 << (width - 1)) else a
        result = signed >> count
    elif op in ("rol", "ror"):
        count %= width
        result = (
            ((a << count) | (a >> (width - count)))
            if op == "rol"
            else ((a >> count) | (a << (width - count)))
        )
    elif op == "not":
        result = ~a
    elif op == "neg":
        result = -a
    elif op == "bswap":
        result = int.from_bytes(a.to_bytes(width // 8, "little"), "big")
    else:
        return None
    return result & mask


@dataclass(frozen=True, slots=True)
class Facts:
    bits: int = 0
    known: int = 0
    choices: tuple[int, ...] | None = None

    @classmethod
    def const(cls, value: int, width: int) -> Facts:
        mask = (1 << width) - 1
        return cls(value & mask, mask, (value & mask,))

    def get(self, width: int) -> int | None:
        mask = (1 << width) - 1
        return self.bits & mask if self.known & mask == mask else None

    def extract(self, offset: int, width: int) -> Facts:
        mask = (1 << width) - 1
        choices = (
            None
            if self.choices is None
            else tuple(sorted({(value >> offset) & mask for value in self.choices}))
        )
        return Facts(
            (self.bits >> offset) & mask, (self.known >> offset) & mask, choices
        )

    def join(self, other: Facts, width: int) -> Facts:
        known = self.known & other.known & ~(self.bits ^ other.bits)
        values = None
        if self.choices is not None and other.choices is not None:
            choices = tuple(sorted(set(self.choices + other.choices)))
            if len(choices) <= 2:
                values = choices
        return Facts(self.bits & known, known, values)

    def assume_zero(self, zero: bool, width: int) -> Facts | None:
        if self.choices is not None:
            choices = [value for value in self.choices if (value == 0) == zero]
            if not choices:
                return None
            result = Facts.const(choices[0], width)
            for value in choices[1:]:
                result = result.join(Facts.const(value, width), width)
            return result
        if zero:
            return None if self.bits & self.known else Facts.const(0, width)
        return self

    def binary(self, op: str, other: Facts, width: int) -> Facts:
        mask = (1 << width) - 1
        if self.choices is not None and other.choices is not None:
            values = {
                calculate(op, a, b, width)
                for a, b in product(self.choices, other.choices)
            }
            if None not in values and len(values) <= 2:
                values = sorted(values)
                result = Facts.const(values[0], width)
                for value in values[1:]:
                    result = result.join(Facts.const(value, width), width)
                return result
        if op in ("and", "or", "xor"):
            if op == "and":
                known = (
                    (self.known & other.known)
                    | (self.known & ~self.bits)
                    | (other.known & ~other.bits)
                )
                bits = self.bits & other.bits
            elif op == "or":
                known = (
                    (self.known & other.known)
                    | (self.known & self.bits)
                    | (other.known & other.bits)
                )
                bits = self.bits | other.bits
            else:
                known = self.known & other.known
                bits = self.bits ^ other.bits
            known &= mask
            return Facts(bits & known, known)
        count = other.get(width)
        if count is not None and op in ("shl", "shr", "rol", "ror", "sar"):
            count &= 63 if width == 64 else 31
            if op in ("rol", "ror"):
                return Facts(
                    calculate(op, self.bits, count, width),
                    calculate(op, self.known, count, width),
                )
            if not count:
                return self.extract(0, width)
            if op == "shl":
                known = ((self.known << count) | ((1 << count) - 1)) & mask
                return Facts((self.bits << count) & known, known)
            if op == "shr":
                known = (self.known >> count) | (mask ^ (mask >> count))
                return Facts((self.bits >> count) & known, known)
            sign = 1 << (width - 1)
            known = self.known >> count
            bits = self.bits >> count
            if self.known & sign:
                high = mask ^ (mask >> count)
                known |= high
                if self.bits & sign:
                    bits |= high
            return Facts(bits & known, known)
        if op == "and" and (self.get(width) == 1 or other.get(width) == 1):
            return Facts(0, mask ^ 1, (0, 1))
        if op == "mul":
            constant, variable = (
                (count, self) if count is not None else (self.get(width), other)
            )
            if (
                constant is not None
                and variable.known & (mask ^ 1) == mask ^ 1
                and variable.bits == 0
            ):
                return Facts.const(0, width).join(Facts.const(constant, width), width)
        return Facts()


@dataclass(frozen=True, slots=True)
class Value:
    expr: int
    facts: Facts = Facts()

    def get(self, expressions: Expressions) -> int | None:
        return self.facts.get(expressions.node(self.expr).width)
