"""Run generated instruction vectors in a separate verification process."""

import importlib.util
import json
import subprocess
import sys

import pytest


def execute(
    code: bytes,
    bitness: int,
    *,
    registers=None,
    flags=0x202,
    address=0x400000,
    memory=None,
    steps=100000,
    entry=None,
    returns=None,
):
    if importlib.util.find_spec("unicorn") is None:
        pytest.skip("Install the verification extra to check native execution")
    script = """
import json, sys
import unicorn
from unicorn import x86_const as x
p = json.load(sys.stdin)
u = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64 if p['bitness'] == 64 else unicorn.UC_MODE_32)
code = bytes.fromhex(p['code'])
at = p['address']
u.mem_map(at & ~4095, ((at & 4095) + len(code) + 4095) & ~4095)
u.mem_write(at, code)
u.mem_map(0x20000000, 0x200000)
sp = 0x20100000
width = p['bitness'] // 8
stop = 0x30000000
u.mem_map(stop, 4096)
u.mem_write(sp, stop.to_bytes(width, 'little'))
pages = set(range(at & ~4095, ((at + len(code) + 4095) & ~4095), 4096))
pages.update(range(0x20000000, 0x20200000, 4096))
pages.add(stop)
registers = ['RAX', 'RCX', 'RDX', 'RBX', 'RSP', 'RBP', 'RSI', 'RDI'] + ['R'+str(i) for i in range(8, 16)] if width == 8 else ['EAX', 'ECX', 'EDX', 'EBX', 'ESP', 'EBP', 'ESI', 'EDI']
for i, name in enumerate(registers):
    value = p['registers'].get(str(i), sp if i == 4 else 0x123400+i*0x103)
    u.reg_write(getattr(x, 'UC_X86_REG_'+name), value)
for start, data in p['memory']:
    for page in range(start & ~4095, (start + len(bytes.fromhex(data)) + 4095) & ~4095, 4096):
        if page not in pages:
            u.mem_map(page, 4096)
            pages.add(page)
    u.mem_write(start, bytes.fromhex(data))
u.reg_write(x.UC_X86_REG_EFLAGS, p['flags'])
u.emu_start(p['entry'], stop if p['returns'] else at+len(code), count=p['steps'])
print(json.dumps({'registers':[u.reg_read(getattr(x, 'UC_X86_REG_'+name)) for name in registers], 'flags':u.reg_read(x.UC_X86_REG_EFLAGS), 'pc':u.reg_read(x.UC_X86_REG_RIP if width == 8 else x.UC_X86_REG_EIP), 'memory':[[start, bytes(u.mem_read(start,len(bytes.fromhex(data)))).hex()] for start,data in p['memory']]}))
"""
    payload = {
        "code": code.hex(),
        "bitness": bitness,
        "registers": registers or {},
        "flags": flags,
        "address": address,
        "memory": memory or [],
        "steps": steps,
        "entry": address if entry is None else entry,
        "returns": code[-1:] == b"\xc3" or len(code) > 100
        if returns is None
        else returns,
    }
    result = subprocess.run(
        [sys.executable, "-c", script],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)
