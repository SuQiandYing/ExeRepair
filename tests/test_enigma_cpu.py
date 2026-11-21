from __future__ import annotations

import pytest

from exerepair.formats.enigma_cpu import CPU, CodeImage, interpret
from exerepair.formats.enigma_expr import Expressions, Facts, Value
from exerepair.formats.enigma import EnigmaFormatError
from tests.pe_execution import execute


def assemble(text: str, bitness: int, address: int = 0x400000) -> bytes:
    import keystone

    compiler = keystone.Ks(
        keystone.KS_ARCH_X86,
        keystone.KS_MODE_64 if bitness == 64 else keystone.KS_MODE_32,
    )
    return bytes(compiler.asm(text, address)[0])


def machine(text: str, bitness: int):
    image = CodeImage(bitness)
    image.map(0x400000, assemble(text, bitness))
    expressions = Expressions(bitness)
    cpu = CPU(image, expressions, stack=0x20080000, private=((0x20060000, 0x20090000),))
    initial = cpu.initial(0x400000)
    cpu.write(initial, cpu.constant(cpu.stack), bitness // 8, cpu.constant(0x30000000))
    return cpu, initial


@pytest.mark.parametrize("bitness", [32, 64])
def test_static_register_stack_and_overlapping_memory(bitness):
    stack, base, source = (
        ("rsp", "rbp", "rax") if bitness == 64 else ("esp", "ebp", "eax")
    )
    cpu, state = machine(
        f"push {base}; mov {base}, {stack}; sub {stack}, 16; mov dword ptr [{base}-8], 0x12345678; mov byte ptr [{base}-7], 0xab; mov eax, dword ptr [{base}-8]; leave; ret",
        bitness,
    )
    states = interpret(cpu, state, 0x30000000)
    assert len(states) == 1
    assert cpu.reg(states[0], source).get(cpu.expressions) == 0x1234AB78
    assert states[0].registers[4].get(cpu.expressions) == cpu.stack + bitness // 8


@pytest.mark.parametrize("bitness", [32, 64])
def test_static_native_memory_load_preserves_input_identity(bitness):
    cpu, state = machine("mov edx, eax; add edx, 0x64; ret", bitness)
    result = interpret(cpu, state, 0x30000000)[0]
    expression = cpu.expressions.node(cpu.reg(result, "edx").expr)
    assert expression.op == "add"
    assert cpu.reg(result, "edx").get(cpu.expressions) is None


@pytest.mark.parametrize("bitness", [32, 64])
def test_zero_branch_refines_both_candidate_edges(bitness):
    cpu, state = machine(
        "and eax, 1; imul eax, eax, 0x12345678; test eax,eax; jz done; mov edx,eax; done: ret",
        bitness,
    )
    states = interpret(cpu, state, 0x30000000)
    assert len(states) == 2
    assert sorted(cpu.reg(item, "eax").get(cpu.expressions) for item in states) == [
        0,
        0x12345678,
    ]


@pytest.mark.parametrize(
    "text,a,carry",
    [
        ("adc al, 0", 0x7F, True),
        ("sbb al, 0x7f", 0, True),
        ("ror al, 1", 0x81, False),
        ("sar al, 1", 0x80, False),
    ],
)
def test_static_known_flags_match_instruction_execution(text, a, carry):
    code = assemble(text, 32)
    actual = execute(code, 32, registers={"0": a}, flags=0x202 | int(carry))
    cpu, state = machine(text, 32)
    state.registers[0] = cpu.constant(a)
    state.flags = cpu.constant(0x202 | int(carry))
    cpu.step(state, cpu.image.instruction(state.pc))
    assert state.registers[0].get(cpu.expressions) == actual["registers"][0]
    expected = actual["flags"]
    assert (expected ^ state.flags.facts.bits) & state.flags.facts.known & 0x8D5 == 0


def test_guest_store_and_load_epochs_preserve_order():
    cpu, state = machine("mov edx,[eax]; mov [ecx],ebx; mov ebx,[eax]; ret", 32)
    for _ in range(3):
        cpu.step(state, cpu.image.instruction(state.pc))
    assert [effect[0] for effect in state.effects] == ["read", "store", "read"]
    assert cpu.expressions.node(state.registers[2].expr).args[-1] == 0
    assert cpu.expressions.node(state.registers[3].expr).args[-1] == 1


def test_partial_known_values_and_identity_do_not_force_a_branch():
    cpu, state = machine("mov dl, 0x42; ret", 64)
    cpu.step(state, cpu.image.instruction(state.pc))
    assert cpu.reg(state, "dl").get(cpu.expressions) == 0x42
    assert cpu.reg(state, "edx").get(cpu.expressions) is None
    other = Value(
        cpu.expressions.input(0), Facts.const(0, 64).join(Facts.const(0x1000, 64), 64)
    )
    assert other.facts.assume_zero(False, 64).get(64) == 0x1000


@pytest.mark.parametrize("bitness", [32, 64])
def test_exchange_evaluates_the_memory_address_before_changing_its_base(bitness):
    cpu, state = machine("xchg eax,[eax]; ret", bitness)
    cpu.image.map(0x21000000, (0x11223344).to_bytes(4, "little"))
    state.registers[0] = cpu.constant(0x21000000)
    result = interpret(cpu, state, 0x30000000)[0]
    assert cpu.reg(result, "eax").get(cpu.expressions) == 0x11223344
    assert (
        cpu.read(result, cpu.constant(0x21000000), 4).get(cpu.expressions) == 0x21000000
    )
    actual = execute(
        assemble("xchg eax,[eax]; ret", bitness),
        bitness,
        registers={"0": 0x21000000},
        memory=[(0x21000000, (0x11223344).to_bytes(4, "little").hex())],
    )
    assert actual["registers"][0] == 0x11223344
    assert int.from_bytes(bytes.fromhex(actual["memory"][0][1]), "little") == 0x21000000


@pytest.mark.parametrize("width", [8, 16, 32, 64])
@pytest.mark.parametrize("signed", [False, True])
def test_full_width_multiplication_matches_independent_execution(width, signed):
    bitness = 64 if width == 64 else 32
    a, c, d = {
        8: ("al", "cl", "ah"),
        16: ("ax", "cx", "dx"),
        32: ("eax", "ecx", "edx"),
        64: ("rax", "rcx", "rdx"),
    }[width]
    text = f"{'imul' if signed else 'mul'} {c}; ret"
    cpu, state = machine(text, bitness)
    value = (1 << width) - 1
    state.registers[0] = cpu.constant(value)
    state.registers[1] = cpu.constant(2)
    state.flags = cpu.constant(0x202)
    result = interpret(cpu, state, 0x30000000)[0]
    actual = execute(assemble(text, bitness), bitness, registers={"0": value, "1": 2})
    expected_low = actual["registers"][0] & ((1 << width) - 1)
    expected_high = (
        actual["registers"][0] >> 8 if width == 8 else actual["registers"][2]
    ) & ((1 << width) - 1)
    assert cpu.reg(result, a).get(cpu.expressions) == expected_low
    assert cpu.reg(result, d).get(cpu.expressions) == expected_high
    assert (
        result.flags.facts.bits ^ actual["flags"]
    ) & result.flags.facts.known & 0x801 == 0


@pytest.mark.parametrize("width", [8, 16, 32, 64])
@pytest.mark.parametrize("signed", [False, True])
def test_division_quotient_and_remainder_match_independent_execution(width, signed):
    bitness = 64 if width == 64 else 32
    a, c, d = {
        8: ("al", "cl", "ah"),
        16: ("ax", "cx", "dx"),
        32: ("eax", "ecx", "edx"),
        64: ("rax", "rcx", "rdx"),
    }[width]
    text = f"{'idiv' if signed else 'div'} {c}; ret"
    cpu, state = machine(text, bitness)
    mask = (1 << width) - 1
    dividend = -25 if signed else 25
    low, high = dividend & mask, dividend >> width & mask
    state.registers[0] = cpu.constant(low | (high << 8) if width == 8 else low)
    state.registers[2] = cpu.constant(high)
    state.registers[1] = cpu.constant(3)
    result = interpret(cpu, state, 0x30000000)[0]
    actual = execute(
        assemble(text, bitness),
        bitness,
        registers={"0": low | (high << 8) if width == 8 else low, "2": high, "1": 3},
    )
    assert cpu.reg(result, a).get(cpu.expressions) == actual["registers"][0] & mask
    assert (
        cpu.reg(result, d).get(cpu.expressions)
        == (actual["registers"][0] >> 8 if width == 8 else actual["registers"][2])
        & mask
    )


@pytest.mark.parametrize("divisor,high,message", [(0, 0, "zero"), (1, 1, "overflows")])
def test_division_exceptions_stop_static_analysis(divisor, high, message):
    cpu, state = machine("div ecx; ret", 64)
    state.registers[0] = cpu.constant(0)
    state.registers[2] = cpu.constant(high)
    state.registers[1] = cpu.constant(divisor)
    with pytest.raises(EnigmaFormatError, match=message):
        interpret(cpu, state, 0x30000000)
