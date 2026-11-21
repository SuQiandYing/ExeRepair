"""Specialize serialized VM dispatchers into a graph of native guest effects."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import os
import struct

from .enigma import EnigmaFormatError, PEImage
from .enigma_cpu import Branch, Budget, CPU, CodeImage, State, Transfer
from .enigma_expr import Expressions, Facts, Value
from .enigma_layout import engine_rva
from .enigma_loader import RuntimeRecords, runtime_records
from .enigma_static import decoder, extract_runtime


@dataclass(frozen=True, slots=True)
class Profile:
    loader: bytes
    runtime: RuntimeRecords
    base: int
    runtime_rva: int = 0
    header: bytes = b""

    @classmethod
    def parse(cls, image: bytes) -> Profile:
        pe = PEImage.parse(image)
        nt = struct.unpack_from("<I", image, 0x3C)[0]
        is_runtime = bool(struct.unpack_from("<H", image, nt + 22)[0] & 0x2000)
        if is_runtime:
            try:
                runtime = runtime_records(image)
                return cls(image, runtime, pe.image_base)
            except EnigmaFormatError:
                pass
        loader = extract_runtime(image)
        runtime = runtime_records(loader)
        if runtime.bitness != pe.bitness:
            raise EnigmaFormatError("VM runtime and host architectures differ")
        return cls(
            loader,
            runtime,
            pe.image_base,
            engine_rva(pe, loader),
            image[: pe.size_of_headers],
        )

    @property
    def entries(self) -> tuple[int, ...]:
        return tuple(sorted(root for root, _ in self.runtime.streams))


@dataclass(slots=True)
class End:
    kind: str
    target: int | None = None
    condition: int | None = None
    alternate: int | None = None
    registers: tuple[int, ...] = ()
    flags: int | None = None
    assignments: tuple[tuple[int, int], ...] = ()
    other_assignments: tuple[tuple[int, int], ...] = ()


@dataclass(slots=True)
class Block:
    effects: tuple[tuple, ...] = ()
    end: End | None = None


@dataclass(slots=True)
class Graph:
    session: Session
    start: tuple[str, int]
    blocks: list[Block] = field(default_factory=list)
    cells: dict[tuple, int] = field(default_factory=dict)
    cell_widths: dict[int, int] = field(default_factory=dict)
    live: list[set[int]] = field(default_factory=list)

    def cell(self, storage: tuple, width: int) -> int:
        found = self.cells.get(storage)
        if found is None:
            found = len(self.cells)
            self.cells[storage] = found
            self.cell_widths[found] = width
        return found

    def bind(self, state: State) -> tuple[tuple[tuple[int, int], ...], tuple]:
        expressions = self.session.expressions
        if state.active:
            self.session.retire(state)
        assignments = []

        def value(storage, current):
            node = expressions.node(current.expr)
            control = self.session.control(current)
            immutable = (
                node.op
                in (
                    "const",
                    "input",
                    "private",
                    "function",
                    "continuation",
                    "bytecode",
                    "runtime",
                    "imagebase",
                )
                or expressions.stack_offset(current.expr) is not None
            )
            if control or (not state.active and immutable):
                return current
            width = node.width
            slot = self.cell(storage, width)
            expr = expressions.intern("cell", width, slot)
            if expressions.is_guest(current.expr):
                expr = expressions.guest(expr)
            if expr != current.expr:
                assignments.append((slot, current.expr))
            return Value(expr, current.facts)

        state.registers = [
            value(("register", index), current)
            for index, current in enumerate(state.registers)
        ]
        state.flags = value(("flags",), state.flags)
        addresses = set(state.memory)
        while addresses:
            at = min(addresses)
            aligned = at & ~(self.session.width - 1)
            size = (
                self.session.width
                if all(
                    aligned + offset in addresses
                    for offset in range(self.session.width)
                )
                else 1
            )
            at = aligned if size > 1 else at
            current = self.session.cpu.read(state, self.session.cpu.constant(at), size)
            current = value(("memory", at, size), current)
            self.session.cpu.write(state, self.session.cpu.constant(at), size, current)
            addresses.difference_update(range(at, at + size))
        state.effects.clear()
        state.epoch = 0
        state.guest_memory.clear()

        def abstract(current):
            facts = (
                current.facts
                if not state.active
                or self.session.control(current)
                or self.session.pointer_choices(current)
                else Facts()
            )
            return current.expr, facts

        guest = tuple(
            (
                key,
                facts
                if facts.choices is not None
                and any(
                    self.session.loader <= p < self.session.callbacks + 0x2000
                    for p in facts.choices
                )
                else Facts(),
            )
            for key, facts in sorted(state.guest_values.items())
        )
        key = (
            state.pc,
            state.active,
            state.guest_sp,
            tuple(abstract(current) for current in state.registers),
            abstract(state.flags),
            tuple(
                (at, abstract(current)) for at, current in sorted(state.memory.items())
            ),
            guest,
        )
        return tuple(assignments), key

    def join(self, old: State, incoming: State) -> bool:
        changed = False
        width = self.session.bitness
        for index, (a, b) in enumerate(zip(old.registers, incoming.registers)):
            facts = a.facts.join(b.facts, width)
            changed |= facts != a.facts
            old.registers[index] = Value(a.expr, facts)
        facts = old.flags.facts.join(incoming.flags.facts, width)
        changed |= facts != old.flags.facts
        old.flags = Value(old.flags.expr, facts)
        for at, a in list(old.memory.items()):
            b = incoming.memory[at]
            facts = a.facts.join(b.facts, 8)
            changed |= facts != a.facts
            old.memory[at] = Value(a.expr, facts)
        for key, a in list(old.words.items()):
            b = incoming.words.get(key)
            facts = a.facts.join(b.facts, key[1] * 8) if b is not None else Facts()
            changed |= facts != a.facts
            old.words[key] = Value(a.expr, facts)
        old.retired = max(old.retired, incoming.retired)
        for key, facts in list(old.guest_values.items()):
            joined = facts.join(incoming.guest_values[key], key[1] * 8)
            changed |= joined != facts
            old.guest_values[key] = joined
        return changed

    @classmethod
    def recover(cls, session: Session, start: tuple[str, int]) -> Graph:
        graph = cls(session, start, [Block()])
        states = [session.initial]
        pending = deque([0])
        queued = {0}
        keys = {}

        def successor(state):
            assignments, key = graph.bind(state)
            found = keys.get(key)
            if found is None:
                found = len(states)
                keys[key] = found
                states.append(state)
                graph.blocks.append(Block())
                pending.append(found)
                queued.add(found)
            elif graph.join(states[found], state) and found not in queued:
                pending.append(found)
                queued.add(found)
            return found, assignments

        while pending:
            session.budget.check("VM control-flow recovery")
            index = pending.popleft()
            queued.remove(index)
            state = states[index].clone()
            kind, event = session.advance(state)
            effects = tuple(
                (
                    "store",
                    session.export(effect[1]),
                    session.export(effect[2]),
                    *effect[3:],
                )
                if effect[0] == "store"
                else effect
                for effect in state.effects
            )
            if kind == "case":
                selector, tail = event
                session.enter_case(state, selector, tail)
                target, assignments = successor(state)
                end = End("next", target=target, assignments=assignments)
            elif kind == "branch":
                alternate = state.clone()
                if not session.cpu.refine(
                    alternate, event, True
                ) or not session.cpu.refine(state, event, False):
                    raise EnigmaFormatError("Contradictory VM branch facts")
                alternate.pc = event.target
                state.pc = event.following
                target, assignments = successor(state)
                other, other_assignments = successor(alternate)
                end = End(
                    "branch",
                    target=target,
                    alternate=other,
                    condition=event.condition.expr,
                    assignments=assignments,
                    other_assignments=other_assignments,
                )
            else:
                target = session.export(event.expr)
                end = End(
                    "transfer",
                    target=target,
                    registers=tuple(
                        session.export(value.expr) for value in state.registers
                    ),
                    flags=state.flags.expr,
                )
            graph.blocks[index] = Block(effects, end)
        for block in graph.blocks:
            end = block.end
            if end.kind == "transfer":
                end.target = session.export(end.target)
                end.registers = tuple(session.export(value) for value in end.registers)
                end.flags = session.export(end.flags)
            else:
                end.assignments = tuple(
                    (slot, session.export(value)) for slot, value in end.assignments
                )
                end.other_assignments = tuple(
                    (slot, session.export(value))
                    for slot, value in end.other_assignments
                )
                if end.kind == "branch":
                    end.condition = session.export(end.condition)
            block.effects = tuple(
                ("read", session.export(effect[1])) if effect[0] == "read" else effect
                for effect in block.effects
            )
        graph.optimize()
        return graph

    def optimize(self) -> None:
        expressions = self.session.expressions
        live = [set() for _ in self.blocks]

        def cells(roots):
            pending = list(roots)
            seen = set()
            result = set()
            while pending:
                value = pending.pop()
                if value in seen:
                    continue
                seen.add(value)
                node = expressions.node(value)
                if node.op == "cell":
                    result.add(node.args[0])
                pending.extend(expressions.children(value))
            return result

        changed = True
        while changed:
            self.session.budget.check("VM data-flow optimization")
            changed = False
            for index in range(len(self.blocks) - 1, -1, -1):
                block = self.blocks[index]
                end = block.end
                roots = []
                if end.kind == "transfer":
                    roots.extend(end.registers)
                    roots.extend((end.flags, end.target))
                else:
                    needed = live[end.target].copy()
                    if end.kind == "branch":
                        needed |= live[end.alternate]
                        roots.append(end.condition)
                    assigned = set()
                    for slot, expression in end.assignments + end.other_assignments:
                        if slot in needed:
                            assigned.add(slot)
                            roots.append(expression)
                    needed -= assigned
                for effect in block.effects:
                    if effect[0] == "store":
                        roots.extend(effect[1:3])
                current = cells(roots)
                if end.kind != "transfer":
                    current |= needed
                if current != live[index]:
                    changed = True
                    live[index] = current
        for block in self.blocks:
            end = block.end
            if end.kind != "transfer":
                end.assignments = tuple(
                    (slot, value)
                    for slot, value in end.assignments
                    if slot in live[end.target]
                    and expressions.node(value)
                    != expressions.node(
                        expressions.intern("cell", self.cell_widths[slot], slot)
                    )
                )
                if end.kind == "branch":
                    end.other_assignments = tuple(
                        (slot, value)
                        for slot, value in end.other_assignments
                        if slot in live[end.alternate]
                    )
        self.live = live


class Session:
    def __init__(
        self, profile: Profile, start: tuple[str, int], root: int, budget: Budget
    ) -> None:
        self.profile = profile
        self.runtime = profile.runtime
        self.bitness = self.runtime.bitness
        self.width = self.bitness // 8
        self.base = profile.base
        self.mask = (1 << self.bitness) - 1
        self.budget = budget
        self.expressions = Expressions(self.bitness)
        self.exports: dict[int, int] = {}
        self.addresses: dict[int, int | None] = {}
        maximum = max(profile.entries + (len(profile.loader),))
        self.loader = (self.base + maximum + len(profile.loader) + 0xFFFF) & ~0xFFFF
        self.dispatch = (self.loader + len(profile.loader) + 0xFFFF) & ~0xFFFF
        self.heap = (self.dispatch + len(self.runtime.dispatcher) + 0xFFFF) & ~0xFFFF
        self.context = self.heap + 0x1000000
        self.stack = self.context + 0x20000
        self.stop = self.stack + 0x20000
        self.callbacks = self.stop + 16
        if self.callbacks + 0x2000 > self.mask:
            raise EnigmaFormatError("VM analysis address space overflow")
        self.cursor = self.heap
        self.image = CodeImage(self.bitness)
        self.image.map(self.loader, profile.loader)
        if self.bitness == 32:
            self.image.map(self.context, bytes(0x10000))
        dispatcher = bytearray(self.runtime.dispatcher)
        for index, offset in enumerate(self.runtime.patches[:9]):
            target = (
                self.dispatch
                if index == 3
                else self.dispatch + self.runtime.patches[10]
                if index == 6
                else self.callbacks + index * 16
            )
            dispatcher[offset : offset + self.width] = target.to_bytes(
                self.width, "little"
            )
        self.image.map(self.dispatch, dispatcher)
        decoded = list(decoder(self.bitness).disasm(self.runtime.dispatcher, 0))
        if (
            not decoded
            or sum(item.size for item in decoded) != len(self.runtime.dispatcher)
            or decoded[-1].mnemonic != "jmp"
            or decoded[-1].operands[0].type != 2
            or not 0 <= decoded[-1].operands[0].imm < self.runtime.patches[10]
        ):
            raise EnigmaFormatError("VM continuation does not return to its decoder")
        self.decoder = self.dispatch + decoded[-1].operands[0].imm
        self.trampoline = self.dispatch - 0x1000
        self.image.map(self.trampoline, self.jump(self.trampoline, self.dispatch))
        self.entry = (
            self.base + root if start[0] == "function" else self.callbacks + 0x1000
        )
        if start[0] == "function":
            if start[1] not in profile.entries:
                raise EnigmaFormatError(
                    f"RVA 0x{start[1]:x} is not a registered VM entry"
                )
            self.entry = self.base + start[1]
            entry_code = self.jump(self.entry, self.trampoline, call=True)
        else:
            entry_code = self.thunk_bytes(self.loader + start[1])
        self.image.map(self.entry, entry_code)
        self.entry_size = len(entry_code)
        self.cpu = CPU(
            self.image,
            self.expressions,
            stack=self.stack,
            private=(
                (self.loader, self.dispatch),
                (self.heap, self.callbacks + 0x2000),
            ),
            fixed_header=self.header_fields(),
        )
        self.initial = self.cpu.initial(self.entry)
        self.cases: dict[int, tuple[int, int]] = {}
        self.thunks: dict[int, int] = {}
        self.guest_layout: tuple[int, ...] | None = None
        self.initializer: dict[int, int] = {}
        self.cursor_scores: dict[int, int] = {}
        self.minimum_stack = self.stack

    def header_fields(self) -> dict[int, int]:
        header = self.profile.header
        if not header:
            return {
                self.base + index: byte
                for index, byte in enumerate(self.profile.loader[:2])
            }
        nt = int.from_bytes(header[0x3C:0x40], "little")
        optional = nt + 24
        directory = optional + (112 if self.bitness == 64 else 96)
        capacity = int.from_bytes(header[nt + 20 : nt + 22], "little")
        fields = [(0, 2), (0x3C, 4), (nt, 4), (nt + 4, 2), (optional, 2)]
        if directory <= optional + capacity:
            count = int.from_bytes(header[directory - 4 : directory], "little")
            if count >= 16:
                fields.append((directory - 4, 4))
        if directory + 15 * 8 <= optional + capacity and not any(
            header[directory + 14 * 8 : directory + 15 * 8]
        ):
            fields.append((directory + 14 * 8, 8))
        fixed = {}
        for offset, length in fields:
            if offset < 0 or offset + length > len(header):
                raise EnigmaFormatError("Stable PE field is outside the host headers")
            fixed.update(
                (self.base + offset + index, byte)
                for index, byte in enumerate(header[offset : offset + length])
            )
        return fixed

    def jump(self, address: int, target: int, *, call: bool = False) -> bytes:
        delta = target - address - 5
        if self.bitness == 64 and not -(1 << 31) <= delta < 1 << 31:
            raise EnigmaFormatError(
                "VM analysis branch is outside relative address range"
            )
        return bytes((0xE8 if call else 0xE9,)) + struct.pack("<I", delta & 0xFFFFFFFF)

    def allocate(self, data: bytes) -> int:
        at = self.cursor
        self.cursor = (at + len(data) + 15) & ~15
        if self.cursor >= self.context:
            raise EnigmaFormatError("VM handler arena is exhausted")
        self.image.map(at, data)
        return at

    def thunk_bytes(self, source: int) -> bytes:
        target = self.dispatch + self.runtime.patches[9]
        if self.bitness == 32:
            return (
                b"\x68"
                + bytes(4)
                + b"\x68"
                + struct.pack("<I", source)
                + b"\x68"
                + struct.pack("<I", target)
                + b"\xc3"
            )
        return (
            b"\x6a\x00\xff\x35\x06\x00\x00\x00\xff\x25\x08\x00\x00\x00"
            + struct.pack("<QQ", source, target)
        )

    def pointer_choices(self, value: Value) -> bool:
        return value.facts.choices is not None and any(
            self.loader <= pointer < self.callbacks + 0x2000
            for pointer in value.facts.choices
        )

    def control(self, value: Value) -> bool:
        node = self.expressions.node(value.expr)
        numeric = value.get(self.expressions)
        return (
            node.op
            in (
                "private",
                "function",
                "continuation",
                "bytecode",
                "runtime",
                "imagebase",
            )
            or self.expressions.stack_offset(value.expr) is not None
            or (
                numeric is not None and self.loader <= numeric < self.callbacks + 0x2000
            )
        )

    def private_value(self, address: int) -> Value:
        return Value(
            self.expressions.intern("private", self.bitness, address),
            Facts.const(address, self.bitness),
        )

    def argument(self, state: State, index: int) -> Value:
        offset = 0x28 if self.bitness == 64 else 4
        pointer = (
            self.cpu.required(state.registers[4], "VM callback stack")
            + offset
            + index * self.width
        )
        return self.cpu.read(state, self.cpu.constant(pointer), self.width)

    def callback_return(self, state: State, value: Value, consumed: int) -> None:
        target = self.cpu.pop(state)
        state.pc = self.cpu.required(target, "VM callback return")
        if self.bitness == 32:
            state.registers[4] = self.cpu.operation(
                "add", state.registers[4], self.cpu.constant(consumed), 32
            )
        state.registers[0] = value
        for register in (1, 2, 8, 9, 10, 11) if self.bitness == 64 else (1, 2):
            state.registers[register] = self.cpu.unknown()
        preserved = self.cpu.operation(
            "and", state.flags, self.cpu.constant(~0x8D5), self.bitness
        )
        unknown = self.cpu.operation(
            "and", self.cpu.unknown(), self.cpu.constant(0x8D5), self.bitness
        )
        state.flags = self.cpu.operation("or", preserved, unknown, self.bitness)

    def enter_case(self, state: State, selector: int, tail: int) -> None:
        if selector in self.cases:
            target, before = self.cases[selector]
            if before != tail:
                raise EnigmaFormatError("VM selector has inconsistent continuations")
        else:
            handlers = dict(self.runtime.handlers)
            if selector not in handlers:
                raise EnigmaFormatError(f"VM selector 0x{selector:x} has no handler")
            data = handlers[selector]
            target = self.allocate(data + self.jump(self.cursor + len(data), tail))
            self.cases[selector] = target, tail
        self.callback_return(state, self.private_value(target), 8)
        state.step += 1

    def activate(self, state: State) -> None:
        frame = self.cpu.required(state.registers[5], "VM operand frame")
        if not self.stack - 0x10000 <= frame <= self.stack:
            raise EnigmaFormatError("VM frame is outside its analysis stack")
        offsets = {}
        for at in range(frame, self.stack, self.width):
            value = self.cpu.read(state, self.cpu.constant(at), self.width)
            node = self.expressions.node(value.expr)
            if self.initializer.get(at) == value.expr:
                continue
            if node.op == "input" and node.args[0] <= len(state.registers):
                register = node.args[0]
                if register in offsets:
                    raise EnigmaFormatError("Ambiguous saved VM register location")
                offsets[register] = at - frame
        if len(offsets) != len(state.registers) + 1:
            raise EnigmaFormatError(
                "VM initializer does not expose all guest registers and flags"
            )
        self.guest_layout = tuple(
            offsets[index] for index in range(len(state.registers) + 1)
        )
        state.guest_sp = frame + offsets[4]
        value = self.cpu.read(state, self.cpu.constant(state.guest_sp), self.width)
        self.cpu.write(
            state,
            self.cpu.constant(state.guest_sp),
            self.width,
            Value(self.expressions.guest(value.expr), value.facts),
        )
        state.registers[4] = self.private_value(
            self.cpu.required(state.registers[4], "private operand stack")
        )
        state.registers[5] = self.private_value(frame)
        state.active = True
        self.initializer.clear()

    def retire(self, state: State) -> None:
        if self.expressions.is_guest(state.registers[4].expr):
            return
        sp = self.cpu.required(state.registers[4], "private VM stack")
        bp = state.registers[5].get(self.expressions)
        end = (
            min(sp, bp)
            if bp is not None and self.stack - 0x10000 <= bp <= self.stack
            else sp
        )
        end = max(self.stack - 0x10000, min(self.stack + 0x10000, end))
        state.retired = max(state.retired, end)
        state.memory = {
            at: value
            for at, value in state.memory.items()
            if not self.stack - 0x10000 <= at < end
        }
        state.words = {
            (at, size): value
            for (at, size), value in state.words.items()
            if not self.stack - 0x10000 <= at < end
        }

    def callback(self, state: State, index: int) -> None:
        if index == 0:
            source = self.cpu.required(
                self.argument(state, 0), "VM continuation source"
            )
            stream = any(
                self.loader + at <= source < self.loader + at + len(data)
                for at, (_, data) in zip(
                    self.runtime.stream_offsets, self.runtime.streams
                )
            )
            if not stream and (
                source < self.base or self.loader <= source < self.callbacks + 0x2000
            ):
                raise EnigmaFormatError("VM continuation is outside its source image")
            if source not in self.thunks:
                self.thunks[source] = self.allocate(self.thunk_bytes(source))
            value = Value(
                self.expressions.intern(
                    "continuation" if stream else "function",
                    self.bitness,
                    source - (self.loader if stream else self.base),
                ),
                Facts.const(self.thunks[source], self.bitness),
            )
            consumed = 4
        elif index == 1:
            value, consumed = self.private_value(self.context), 4
        elif index == 2:
            value = Value(
                self.expressions.intern("imagebase", self.bitness),
                Facts.const(self.base, self.bitness),
            )
            consumed = 0
        elif index in (4, 5):
            source = self.cpu.required(self.argument(state, 0), "VM stream lookup")
            candidates = [
                (root, self.loader + offset)
                for offset, (root, _) in zip(
                    self.runtime.stream_offsets, self.runtime.streams
                )
            ]
            target = (
                next(
                    (
                        pointer
                        for root, pointer in candidates
                        if self.base + root == source
                    ),
                    0,
                )
                if index == 4
                else max(
                    (pointer for _, pointer in candidates if pointer < source),
                    default=0,
                )
            )
            value = self.private_value(target) if target else self.cpu.constant(0)
            consumed = 4
        elif index == 8:
            source, destination = self.argument(state, 0), self.argument(state, 1)
            size = self.cpu.required(self.argument(state, 2), "VM copy size")
            if size & (1 << (self.bitness - 1)):
                size = 0
            for offset in range(size):
                self.budget.check("VM forward copy")
                delta = self.cpu.constant(offset)
                pointer = self.cpu.operation("add", source, delta, self.bitness)
                value = self.cpu.read(state, pointer, 1)
                pointer = self.cpu.operation("add", destination, delta, self.bitness)
                self.cpu.write(state, pointer, 1, value)
            value, consumed = destination, 12
        else:
            raise EnigmaFormatError(f"Unsupported VM callback {index}")
        self.callback_return(state, value, consumed)

    def advance(self, state: State) -> tuple[str, object]:
        visited = set()
        while True:
            self.budget.check("VM handler interpretation")
            pc = state.pc
            if pc == self.dispatch + self.runtime.patches[10]:
                state.pc = self.decoder
                continue
            if pc == self.stop:
                state.registers[4] = Value(
                    self.expressions.guest(self.expressions.input(4)),
                    state.registers[4].facts,
                )
                value = self.cpu.read(state, state.registers[4], self.width)
                state.registers[4] = self.cpu.operation(
                    "add",
                    state.registers[4],
                    self.cpu.constant(self.width),
                    self.bitness,
                )
                return "transfer", value
            if self.callbacks <= pc < self.callbacks + 9 * 16:
                if (pc - self.callbacks) % 16:
                    raise EnigmaFormatError("Misaligned VM callback")
                index = (pc - self.callbacks) // 16
                if index == 7:
                    if state.step == 0:
                        self.initializer = {
                            at: self.cpu.read(
                                state, self.cpu.constant(at), self.width
                            ).expr
                            for at, size in state.words
                            if size == self.width
                        }
                    elif state.step == 1 and not state.active:
                        self.activate(state)
                    selector = self.cpu.required(self.argument(state, 0), "VM selector")
                    tail = self.cpu.required(
                        self.argument(state, 1), "VM handler continuation"
                    )
                    return "case", (selector, tail)
                self.callback(state, index)
                continue
            internal = (
                (self.entry <= pc < self.entry + self.entry_size and state.step == 0)
                or pc == self.trampoline
                or self.dispatch <= pc < self.dispatch + len(self.runtime.dispatcher)
                or self.heap <= pc < self.cursor
            )
            if not internal:
                return "transfer", Value(
                    self.expressions.intern("function", self.bitness, pc - self.base),
                    Facts.const(pc, self.bitness),
                )
            key = (
                pc,
                tuple(state.registers),
                state.flags,
                tuple(sorted(state.memory.items())),
            )
            if key in visited:
                raise EnigmaFormatError(f"VM internal loop repeats at 0x{pc:x}")
            visited.add(key)
            instruction = self.image.instruction(pc)
            if (
                self.dispatch <= pc < self.dispatch + len(self.runtime.dispatcher)
                and instruction.mnemonic == "mov"
                and len(instruction.operands) == 2
                and instruction.operands[1].type == 3
                and instruction.operands[1].mem.base
                and instruction.reg_name(instruction.operands[1].mem.base)
                in ("ebp", "rbp")
            ):
                pointer = self.cpu.operand(
                    state, instruction, instruction.operands[1]
                ).get(self.expressions)
                if pointer is not None and any(
                    self.loader + at <= pointer < self.loader + at + len(stream)
                    for at, (_, stream) in zip(
                        self.runtime.stream_offsets, self.runtime.streams
                    )
                ):
                    offset = instruction.operands[1].mem.disp
                    self.cursor_scores[offset] = self.cursor_scores.get(offset, 0) + 1
            if pc == self.decoder and state.active and self.cursor_scores:
                offset = max(self.cursor_scores, key=self.cursor_scores.get)
                frame = self.cpu.required(state.registers[5], "VM decoder frame")
                cursor = self.cpu.read(
                    state, self.cpu.constant(frame + offset), self.width
                )
                pointer = self.cpu.required(cursor, "VM bytecode cursor")
                if any(
                    self.loader + at <= pointer < self.loader + at + len(stream)
                    for at, (_, stream) in zip(
                        self.runtime.stream_offsets, self.runtime.streams
                    )
                ):
                    self.cpu.write(
                        state,
                        self.cpu.constant(frame + offset),
                        self.width,
                        self.private_value(pointer),
                    )
            sp = state.registers[4].get(self.expressions)
            if sp is not None:
                self.minimum_stack = min(self.minimum_stack, sp)
            event = self.cpu.step(state, instruction)
            if isinstance(event, Branch):
                return "branch", event
            if isinstance(event, Transfer):
                numeric = event.target.get(self.expressions)
                if numeric is None:
                    return "transfer", event.target
                if numeric in self.thunks.values():
                    return "transfer", event.target

    def private_address(self, expression: int) -> int | None:
        if expression in self.addresses:
            return self.addresses[expression]
        node = self.expressions.node(expression)
        if node.op in ("private", "const"):
            address = node.args[0]
        elif node.op in ("add", "sub"):
            left, right = (self.private_address(child) for child in node.args)
            address = (
                (left + right if node.op == "add" else left - right) & self.mask
                if left is not None and right is not None
                else None
            )
        else:
            address = None
        self.addresses[expression] = address
        return address

    def export(self, expression: int) -> int:
        if expression in self.exports:
            return self.exports[expression]
        self.budget.check("VM data linking")
        original = expression
        node = self.expressions.node(expression)
        at = self.private_address(expression)
        if (
            node.width == self.bitness
            and at is not None
            and self.loader <= at < self.loader + len(self.profile.loader)
        ):
            stream = any(
                self.loader + offset <= at < self.loader + offset + len(stream)
                for offset, (_, stream) in zip(
                    self.runtime.stream_offsets, self.runtime.streams
                )
            )
            result = self.expressions.intern(
                "bytecode" if stream else "runtime", self.bitness, at - self.loader
            )
            self.exports[expression] = result
            return result
        children = self.expressions.children(expression)
        if children:
            replacements = {child: self.export(child) for child in children}
            if node.op in ("add", "sub") and at is None:
                for child, replacement in replacements.items():
                    linked = self.expressions.node(replacement)
                    if linked.op == "bytecode":
                        replacements[child] = self.expressions.intern(
                            "runtime", linked.width, *linked.args
                        )
            if node.op == "flags":
                args = (
                    node.args[0],
                    *(replacements[child] for child in node.args[1:4]),
                    node.args[4],
                    node.args[5],
                )
            elif node.op == "condition":
                args = (node.args[0], replacements[node.args[1]])
            elif node.op in (
                "extract",
                "load",
                "zero",
                "sign",
                "guest",
                "not",
                "neg",
                "bswap",
            ):
                args = (replacements[node.args[0]], *node.args[1:])
            elif node.op == "insert":
                args = (
                    replacements[node.args[0]],
                    replacements[node.args[1]],
                    *node.args[2:],
                )
            elif node.op == "divide":
                args = (
                    *(replacements[child] for child in node.args[:3]),
                    *node.args[3:],
                )
            else:
                args = tuple(replacements[child] for child in children)
            expression = self.expressions.intern(node.op, node.width, *args)
        self.exports[original] = expression
        return expression


def compile_graphs(
    profile: Profile, roots: tuple[int, ...], *, seconds: float | None = None
) -> list[Graph]:
    if not roots or any(root not in profile.entries for root in roots):
        raise EnigmaFormatError(
            "Requested RVA is not a registered VM entry; use scan mode"
        )
    if seconds is None:
        try:
            seconds = float(os.environ.get("EXEREPAIR_VM_TIMEOUT_SECONDS", "180"))
        except ValueError as error:
            raise EnigmaFormatError("Invalid VM timeout") from error
    budget = Budget(seconds)
    pending = deque(("function", root) for root in roots)
    visited = set()
    graphs = []
    while pending:
        budget.check("VM function queue")
        start = pending.popleft()
        if start in visited:
            continue
        visited.add(start)
        graph = Graph.recover(Session(profile, start, roots[0], budget), start)
        expressions = graph.session.expressions
        seen = set()
        nodes = []
        for block in graph.blocks:
            end = block.end
            if end.kind == "transfer":
                nodes.extend(end.registers + (end.flags, end.target))
            else:
                nodes.extend(
                    value for _, value in end.assignments + end.other_assignments
                )
            for effect in block.effects:
                if effect[0] == "store":
                    nodes.extend(effect[1:3])
        while nodes:
            value = nodes.pop()
            if value in seen:
                continue
            seen.add(value)
            node = expressions.node(value)
            if node.op == "continuation":
                pending.append(("continuation", node.args[0]))
            elif node.op == "function" and node.args[0] in profile.entries:
                pending.append(("function", node.args[0]))
            nodes.extend(expressions.children(value))
        graphs.append(graph)
    return graphs


def startup_bridge(profile: Profile, root: int, host_end: int) -> bytes:
    """Prove and encode a call, stack adjustment and tail transfer for PE32+."""
    if profile.runtime.bitness != 64:
        raise EnigmaFormatError("Startup bridge requires a 64-bit runtime")
    budget = Budget()

    def boundary(start):
        session = Session(profile, start, root, budget)
        session.image.map(session.context, bytes(0x10000))
        state = session.initial.clone()
        while True:
            kind, value = session.advance(state)
            if kind == "case":
                session.enter_case(state, *value)
            elif kind == "branch":
                raise EnigmaFormatError(
                    "Startup bridge has unresolved conditional effects"
                )
            else:
                return session, state, value

    first_session, first, target = boundary(("function", root))
    expressions = first_session.expressions
    target_node = expressions.node(target.expr)
    if target_node.op != "function" or not 0 <= target_node.args[0] < host_end:
        raise EnigmaFormatError("Startup does not resolve to one host call")
    for index, value in enumerate(first.registers):
        if index != 4 and value.expr != expressions.input(index):
            raise EnigmaFormatError("Startup changes a guest register before its call")
    if expressions.stack_offset(first.registers[4].expr) != (1 << 64) - 8:
        raise EnigmaFormatError("Startup call does not preserve the host call stack")
    if first.flags.expr != expressions.input(16):
        raise EnigmaFormatError("Startup changes guest flags before its call")
    continuation = None
    for effect in first.effects:
        if effect[0] != "store":
            continue
        offset = expressions.stack_offset(effect[1])
        if offset is None:
            raise EnigmaFormatError("Startup modifies host memory")
        offset = offset - (1 << 64) if offset & (1 << 63) else offset
        if effect[4] or offset + effect[3] > 0:
            raise EnigmaFormatError("Startup modifies live caller stack")
        node = expressions.node(effect[2])
        if offset < 0 and offset + effect[3] > -8:
            continuation = (
                node.args[0]
                if offset == -8 and effect[3] == 8 and node.op == "continuation"
                else None
            )
    if continuation is None:
        raise EnigmaFormatError("Startup call has no proven VM continuation")
    second_session, second, tail = boundary(("continuation", continuation))
    expressions = second_session.expressions
    tail_node = expressions.node(tail.expr)
    if tail_node.op != "function" or not 0 <= tail_node.args[0] < host_end:
        raise EnigmaFormatError("Startup continuation does not resolve to host code")
    for index, value in enumerate(second.registers):
        if index != 4 and value.expr != expressions.input(index):
            raise EnigmaFormatError("Startup continuation changes a guest register")
    delta = expressions.stack_offset(second.registers[4].expr)
    if delta is None or not 0 <= delta <= 0x10000:
        raise EnigmaFormatError("Startup continuation has an unproven stack adjustment")
    for effect in second.effects:
        if effect[0] == "store":
            offset = expressions.stack_offset(effect[1])
            if offset is not None and offset & (1 << 63):
                offset -= 1 << 64
            if offset is None or effect[4] or offset + effect[3] > delta:
                raise EnigmaFormatError(
                    "Startup continuation modifies live host memory"
                )
    expected = second_session.cpu.initial(0)
    if delta:
        operand = Value(expressions.guest(expressions.input(4)))
        result = second_session.cpu.operation(
            "add", operand, second_session.cpu.constant(delta), 64
        )
        second_session.cpu.flags(
            expected, "add", operand, second_session.cpu.constant(delta), result, 64
        )
    if second.flags.expr != expected.flags.expr:
        raise EnigmaFormatError(
            "Startup continuation flags differ from its stack adjustment"
        )
    code = bytearray(b"\xe8" + struct.pack("<i", target_node.args[0] - root - 5))
    if delta:
        code.extend(
            b"\x48\x83\xc4" + bytes((delta,))
            if delta <= 127
            else b"\x48\x81\xc4" + struct.pack("<I", delta)
        )
    code.extend(b"\xe9" + struct.pack("<i", tail_node.args[0] - root - len(code) - 5))
    return bytes(code)
