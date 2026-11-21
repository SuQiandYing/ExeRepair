"""Optional device filters; every candidate still requires full host validation."""

from __future__ import annotations

import os
from pathlib import Path
import re


_CRC_KERNEL = r"""
extern "C" __global__ void filter_crc(
    const uchar *prefix, const uchar *cipher, uint start, uint count,
    uint length, uint expected, uchar *flags) {
    uint n = blockIdx.x * blockDim.x + threadIdx.x;
    if (n >= count) return;
    uint words[4]; digest(start + n, words);
    uchar s[256];
    for (uint i = 0; i < 256; ++i) s[i] = (uchar)i;
    uint j = 0;
    for (uint i = 0; i < 256; ++i) {
        uint k = i & 31;
        uint key = k < 16 ? prefix[k] : ((words[(k-16)/4] >> (((k-16)&3)*8)) & 255);
        j = (j + s[i] + key) & 255;
        uchar t = s[i]; s[i] = s[j]; s[j] = t;
    }
    uint i = 0; j = 0;
    uint crc = 0xffffffff;
    for (uint at = 0; at < length; ++at) {
        i = (i + 1) & 255; j = (j + s[i]) & 255;
        uchar t = s[i]; s[i] = s[j]; s[j] = t;
        crc ^= cipher[at] ^ s[((uint)s[i] + s[j]) & 255];
        for (uint bit = 0; bit < 8; ++bit) crc = (crc >> 1) ^ ((0u - (crc & 1u)) & 0xedb88320u);
    }
    flags[n] = ((crc ^ 0xffffffff) == expected);
}
"""


def _source() -> str:
    return Path(__file__).with_name("component_prefix.cl").read_text(encoding="utf-8")


class CudaFilter:
    def __init__(self) -> None:
        self._dll_handles = []
        self._libraries = ()
        self._section = None
        self._prefix_data = self._cipher_data = self._flags = None
        self._closed = False
        try:
            from .cuda_runtime import available_runtime

            runtime = available_runtime()
            if runtime is not None:
                self._libraries = runtime.load_libraries()
            directories = [runtime.libraries] if runtime is not None else []
            includes = runtime.includes if runtime is not None else ()
            if os.name == "nt":
                import importlib

                for name in ("nvidia.cuda_nvrtc", "nvidia.cuda_runtime"):
                    try:
                        package = importlib.import_module(name)
                    except ImportError:
                        continue
                    for location in package.__path__:
                        directories.extend(
                            Path(location) / subdirectory
                            for subdirectory in ("bin", "lib")
                        )
                for directory in dict.fromkeys(directories):
                    if directory.is_dir():
                        self._dll_handles.append(os.add_dll_directory(str(directory)))
            import cupy

            if cupy.cuda.runtime.getDeviceCount() < 1:
                raise RuntimeError("No CUDA device is available")
            self.cp = cupy
            self.pool = cupy.cuda.MemoryPool()
            source = _source().replace("__private ", "").replace("__global ", "")
            source = source.replace("__constant ", "__device__ __constant__ ")
            source = source.replace("inline ", "__device__ __forceinline__ ")
            source = source.replace(
                "__kernel void filter", 'extern "C" __global__ void filter'
            )
            source = source.replace(
                "get_global_id(0)", "(blockIdx.x * blockDim.x + threadIdx.x)"
            )
            prelude = "typedef unsigned int uint; typedef unsigned char uchar;\n"
            prelude += "__device__ uint rotate(uint x, uint n) { return (x << n) | (x >> (32 - n)); }\n"
            source = prelude + source + _CRC_KERNEL
            options = ("--std=c++11", *(f"--include-path={path}" for path in includes))
            self.prefix = cupy.RawKernel(source, "filter", options=options)
            self.crc = cupy.RawKernel(source, "filter_crc", options=options)
        except Exception:
            self.close()
            raise

    def scan(self, section, start: int, count: int):
        import numpy as np

        _validate(section, start, count)
        if self._closed:
            raise RuntimeError("CUDA filter is closed")
        cp = self.cp
        with cp.cuda.using_allocator(self.pool.malloc):
            use_prefix = section.descriptor.flags & 1 and len(section.ciphertext) > 128
            data = section.ciphertext[:128] if use_prefix else section.ciphertext
            if section is not self._section:
                self._prefix_data = cp.asarray(
                    np.frombuffer(section.descriptor.seed, dtype=np.uint8)
                )
                self._cipher_data = cp.asarray(np.frombuffer(data, dtype=np.uint8))
                self._section = section
            if self._flags is None or len(self._flags) < count:
                self._flags = cp.empty(count, dtype=cp.uint8)
            prefix, cipher, flags = self._prefix_data, self._cipher_data, self._flags
            common = (prefix, cipher, np.uint32(start), np.uint32(count))
            if use_prefix:
                self.prefix(
                    ((count + 63) // 64,),
                    (64,),
                    (*common, np.uint32(section.descriptor.expanded_size), flags),
                )
            else:
                self.crc(
                    ((count + 63) // 64,),
                    (64,),
                    (
                        *common,
                        np.uint32(len(data)),
                        np.uint32(section.descriptor.crc32),
                        flags,
                    ),
                )
            return cp.asnumpy(flags[:count])

    def close(self) -> None:
        self._section = None
        self._prefix_data = self._cipher_data = self._flags = None
        if hasattr(self, "pool"):
            self.pool.free_all_blocks()
        for handle in reversed(self._dll_handles):
            handle.close()
        self._dll_handles.clear()
        self._libraries = ()
        self._closed = True


_SHADER = """
struct Input {
    seed: array<u32,16>, start: u32, count: u32, length: u32, expected: u32,
    cipher: array<u32>,
};
@group(0) @binding(0) var<storage,read> input: Input;
@group(0) @binding(1) var<storage,read_write> flags: array<u32>;
const K: array<u32,64> = array<u32,64>($K);
const R: array<u32,16> = array<u32,16>($R);
@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) id: vec3<u32>) {
    let n = id.x;
    if n >= input.count { return; }
    var a = 0x67452301u; var b = 0xefcdab89u;
    var c = 0x98badcfeu; var d = 0x10325476u;
    for (var index=0u; index<64u; index++) {
        var f: u32; var g: u32;
        if index<16u { f=(b&c)|((~b)&d); g=index; }
        else if index<32u { f=(d&b)|((~d)&c); g=(5u*index+1u)&15u; }
        else if index<48u { f=b^c^d; g=(3u*index+5u)&15u; }
        else { f=c^(b|(~d)); g=(7u*index)&15u; }
        var word=0u;
        if g==0u { word=input.start+n; }
        else if g==1u { word=128u; }
        else if g==14u { word=32u; }
        let value=a+f+K[index]+word;
        let shift=R[(index/16u)*4u+(index&3u)];
        let next=b+((value<<shift)|(value>>(32u-shift)));
        a=d; d=c; c=b; b=next;
    }
    let words=array<u32,4>(a+0x67452301u,b+0xefcdab89u,c+0x98badcfeu,d+0x10325476u);
    var s: array<u32,256>;
    for (var index=0u; index<256u; index++) { s[index]=index; }
    var j=0u;
    for (var index=0u; index<256u; index++) {
        let k=index&31u;
        var key: u32;
        if k<16u { key=input.seed[k]; }
        else { key=(words[(k-16u)/4u]>>(((k-16u)&3u)*8u))&255u; }
        j=(j+s[index]+key)&255u;
        let temp=s[index]; s[index]=s[j]; s[j]=temp;
    }
    var i=0u; j=0u;
    var crc=0xffffffffu;
    for (var at=0u; at<input.length; at++) {
        i=(i+1u)&255u; j=(j+s[i])&255u;
        let temp=s[i]; s[i]=s[j]; s[j]=temp;
        crc=crc^input.cipher[at]^s[(s[i]+s[j])&255u];
        for (var bit=0u; bit<8u; bit++) { crc=(crc>>1u)^((0u-(crc&1u))&0xedb88320u); }
    }
    flags[n]=select(0u,1u,(crc^0xffffffffu)==input.expected);
}
"""


class WebGPUFilter:
    def __init__(self) -> None:
        import wgpu
        from wgpu.utils import get_default_device

        device = get_default_device()
        if str(device.adapter.info.get("device_type", "")).casefold() == "cpu":
            raise RuntimeError("The available WebGPU adapter is a software device")
        source = _source()
        constants = {}
        for name, size in (("K", 64), ("R", 16)):
            match = re.search(rf"{name}\[{size}\]\s*=\s*\{{([^}}]+)\}}", source)
            if match is None:
                raise RuntimeError("Missing device digest constants")
            constants[name] = match.group(1)
        self.shader = _SHADER.replace("$K", constants["K"]).replace(
            "$R", constants["R"]
        )
        self.device = device
        self.usage = wgpu.BufferUsage
        self.pipeline = device.create_compute_pipeline(
            layout="auto",
            compute={
                "module": device.create_shader_module(code=self.shader),
                "entry_point": "main",
            },
        )
        self._section = None
        self._input = self._output = self._bindings = None
        self._capacity = 0
        self._closed = False

    def scan(self, section, start: int, count: int):
        import numpy as np

        _validate(section, start, count)
        if self._closed:
            raise RuntimeError("WebGPU filter is closed")
        if section is not self._section:
            values = np.empty(20 + len(section.ciphertext), dtype=np.uint32)
            values[:16] = np.frombuffer(section.descriptor.seed, dtype=np.uint8)
            values[16:20] = (
                start,
                count,
                len(section.ciphertext),
                section.descriptor.crc32,
            )
            values[20:] = np.frombuffer(section.ciphertext, dtype=np.uint8)
            replacement = self.device.create_buffer_with_data(
                data=values, usage=self.usage.STORAGE | self.usage.COPY_DST
            )
            if self._input is not None:
                self._input.destroy()
            self._input = replacement
            self._section = section
            self._bindings = None
        else:
            self.device.queue.write_buffer(
                self._input, 64, np.array([start, count], dtype=np.uint32)
            )
        if count > self._capacity:
            replacement = self.device.create_buffer(
                size=count * 4, usage=self.usage.STORAGE | self.usage.COPY_SRC
            )
            if self._output is not None:
                self._output.destroy()
            self._output = replacement
            self._capacity = count
            self._bindings = None
        if self._bindings is None:
            self._bindings = self.device.create_bind_group(
                layout=self.pipeline.get_bind_group_layout(0),
                entries=[
                    {"binding": index, "resource": {"buffer": buffer}}
                    for index, buffer in enumerate((self._input, self._output))
                ],
            )
        encoder = self.device.create_command_encoder()
        work = encoder.begin_compute_pass()
        work.set_pipeline(self.pipeline)
        work.set_bind_group(0, self._bindings)
        work.dispatch_workgroups((count + 63) // 64, 1, 1)
        work.end()
        self.device.queue.submit([encoder.finish()])
        return np.frombuffer(
            self.device.queue.read_buffer(self._output, 0, count * 4), dtype=np.uint32
        ).copy()

    def close(self) -> None:
        for buffer in (self._input, self._output):
            if buffer is not None:
                buffer.destroy()
        self._input = self._output = self._bindings = self._section = None
        self._capacity = 0
        self._closed = True


def _validate(section, start: int, count: int) -> None:
    if len(section.descriptor.seed) != 16 or not section.ciphertext:
        raise ValueError("Device search requires a 16-byte seed and ciphertext")
    if not 0 <= start < 1 << 32 or not 0 < count <= min(1 << 20, (1 << 32) - start):
        raise ValueError("Invalid bounded device search range")
