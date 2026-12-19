'use strict';

const kernel = Process.getModuleByName('kernel32.dll');
const getDriveType = kernel.getExportByName('GetDriveTypeA');
const virtualQuery = new NativeFunction(
  kernel.getExportByName('VirtualQuery'), 'uint32', ['pointer', 'pointer', 'uint32']
);
const wideCharToMultiByte = new NativeFunction(
  kernel.getExportByName('WideCharToMultiByte'), 'int',
  ['uint32', 'uint32', 'pointer', 'int', 'pointer', 'int', 'pointer', 'pointer']
);
const readable = new Set([0x02, 0x04, 0x08, 0x20, 0x40, 0x80]);
const maxModuleSize = 128 * 1024 * 1024;
let captured = false;
let capturedMain = false;
const installationEvidence = [];
const registryHookAddresses = new Set();
const fakeKey = ptr('0x52454732');
const installDirectory = Process.mainModule.path.replace(/[\\/][^\\/]+$/, '');

function mainReturn(ret) {
  const main = Process.mainModule;
  return ret.compare(main.base.add(6)) >= 0 && ret.compare(main.base.add(main.size)) < 0;
}
function registryCall(ret, api, wide, value) {
  if (!mainReturn(ret) || ret.sub(6).readU16() !== 0x15ff) {
    throw new Error('unsupported installation call');
  }
  installationEvidence.push({api, wide, value, return_rva: ret.sub(Process.mainModule.base).toUInt32()});
}
function hookRegistry(module) {
  if (!['advapi32.dll', 'kernelbase.dll'].includes(module.name.toLowerCase())) return;
  for (const wide of [false, true]) {
    const suffix = wide ? 'W' : 'A';
    for (const api of ['RegOpenKeyEx', 'RegQueryValueEx']) {
      const address = module.findExportByName(api + suffix);
      if (address === null || registryHookAddresses.has(address.toString())) continue;
      registryHookAddresses.add(address.toString());
      Interceptor.attach(address, {
        onEnter(args) {
          this.installation = false;
          if (api === 'RegOpenKeyEx') {
            if (!mainReturn(this.returnAddress) || args[0].toUInt32() !== 0x80000002) return;
            const key = wide ? args[1].readUtf16String() : args[1].readCString();
            if (!key || !key.toLowerCase().startsWith('software\\')) return;
            this.installation = true;
            this.out = args[4];
            this.ret = this.returnAddress;
          } else {
            if (!args[0].equals(fakeKey) || !mainReturn(this.returnAddress)) return;
            const value = wide ? args[1].readUtf16String() : args[1].readCString();
            if (!['exe_dir', 'dat_dir', 'dat_setup'].includes(value)) {
              send({event: 'disc_error', message: 'unsupported installation registry value: ' + value});
              return;
            }
            registryCall(this.returnAddress, 'query', wide, value);
            this.installation = true;
            this.type = args[3]; this.data = args[4]; this.size = args[5];
            this.capacity = this.size.isNull() ? 0 : this.size.readU32();
            const contents = value === 'dat_setup' ? 'full' : installDirectory;
            if (wide) {
              this.contents = Memory.allocUtf16String(contents);
              this.required = (contents.length + 1) * 2;
            } else {
              const input = Memory.allocUtf16String(contents);
              this.required = wideCharToMultiByte(0, 0, input, -1, ptr(0), 0, ptr(0), ptr(0));
              if (this.required <= 0) throw new Error('installation directory encoding failed');
              this.contents = Memory.alloc(this.required);
              if (wideCharToMultiByte(
                0, 0, input, -1, this.contents, this.required, ptr(0), ptr(0)
              ) !== this.required) {
                throw new Error('installation directory encoding failed');
              }
            }
          }
        },
        onLeave(result) {
          if (!this.installation) return;
          if (api === 'RegOpenKeyEx') {
            // Restrict discovery to a missing installation key. Existing OS
            // and application keys retain their normal behavior.
            if (![2, 3].includes(result.toUInt32())) return;
            registryCall(this.ret, 'open', wide, '');
            this.out.writePointer(fakeKey);
            result.replace(0);
          } else {
            if (this.size.isNull()) { result.replace(87); return; }
            this.size.writeU32(this.required);
            if (!this.type.isNull()) this.type.writeU32(1);
            if (this.data.isNull()) { result.replace(0); return; }
            if (this.capacity < this.required) { result.replace(234); return; }
            this.data.writeByteArray(this.contents.readByteArray(this.required));
            result.replace(0);
          }
        }
      });
    }
  }
}

function snapshotExecutableSections(base, size, nt) {
  const sectionCount = nt.add(6).readU16();
  const optionalSize = nt.add(20).readU16();
  const headerSize = nt.add(0x54).readU32();
  const table = nt.add(24 + optionalSize);
  const tableEnd = table.sub(base).toUInt32() + sectionCount * 40;
  if (
    sectionCount === 0 || sectionCount > 96 || optionalSize < 0xe0 ||
    headerSize > size || tableEnd > headerSize || headerSize > 0x10000
  ) {
    throw new Error('invalid module headers');
  }
  const result = new Uint8Array(size);
  result.set(new Uint8Array(base.readByteArray(headerSize)), 0);
  const info = Memory.alloc(28);
  for (let index = 0; index < sectionCount; index++) {
    const section = table.add(index * 40);
    const virtualSize = section.add(8).readU32();
    const rva = section.add(12).readU32();
    const rawSize = section.add(16).readU32();
    const flags = section.add(36).readU32();
    if ((flags & 0x20000000) === 0) continue;
    const end = rva + Math.max(virtualSize, rawSize);
    if (rva < 0x1000 || end > size || end <= rva) {
      throw new Error('invalid executable section');
    }
    let position = rva;
    while (position < end) {
      const address = base.add(position);
      if (virtualQuery(address, info, 28) !== 28) {
        throw new Error('VirtualQuery failed');
      }
      const regionBase = info.readPointer().toUInt32();
      const allocationBase = info.add(4).readPointer();
      const regionSize = info.add(12).readU32();
      const state = info.add(16).readU32();
      const protect = info.add(20).readU32();
      const endAddress = Math.min(base.toUInt32() + end, regionBase + regionSize);
      const length = endAddress - address.toUInt32();
      if (length <= 0) throw new Error('invalid memory region');
      if (
        allocationBase.equals(base) && state === 0x1000 &&
        (protect & 0x100) === 0 && readable.has(protect & 0xff)
      ) {
        result.set(new Uint8Array(address.readByteArray(length)), position);
      }
      position += length;
    }
  }
  return result.buffer;
}

Interceptor.attach(getDriveType, {
  onEnter() {
    if (captured) return;
    try {
      const ret = this.returnAddress;
      const prefix = [0x90, 0x83, 0xf8, 0x05, 0x0f, 0x85];
      for (let index = 0; index < prefix.length; index++) {
        if (ret.add(index).readU8() !== prefix[index]) return;
      }
      const info = Memory.alloc(28);
      if (virtualQuery(ret, info, 28) !== 28) return;
      const base = info.add(4).readPointer();
      if (base.readU16() !== 0x5a4d) return;
      const ntOffset = base.add(0x3c).readU32();
      if (ntOffset < 0x40 || ntOffset > 0xf00) return;
      const nt = base.add(ntOffset);
      if (
        nt.readU32() !== 0x4550 || nt.add(4).readU16() !== 0x14c ||
        nt.add(24).readU16() !== 0x10b
      ) return;
      const size = nt.add(0x50).readU32();
      const caller = ret.sub(base).toUInt32();
      if (
        size < 0x1000 || size > maxModuleSize ||
        base.toUInt32() + size > 0x100000000 || caller >= size
      ) return;
      captured = true;
      const image = snapshotExecutableSections(base, size, nt);
      send({event: 'disc_evidence', base: base.toString(), caller_rva: caller}, image);
      recv('disc_patch', function (message) {
        const address = base.add(message.epilogue);
        Memory.patchCode(address, 3, function (code) {
          code.writeByteArray([0x33, 0xc0, 0x40]);
        });
        base.add(message.flag).writeU32(1);
      }).wait();
    } catch (error) {
      if (captured) send({event: 'disc_error', message: String(error)});
    }
  }
});
let messageHooked = false;
function readWindowText(pointer, wide) {
  let text = '';
  const unit = wide ? 2 : 1;
  for (let index = 0; index < 256; index++) {
    const value = wide ? pointer.add(index * unit).readU16() : pointer.add(index).readU8();
    if (value === 0) break;
    text += String.fromCharCode(value);
  }
  return text;
}
function describeText(pointer, wide) {
  const text = readWindowText(pointer, wide);
  return {text, lower: text.toLowerCase()};
}
function hasDiscMarker(text) {
  return [
    'gamedisc', 'game disc', 'disc', 'disk', 'cd-rom', 'japanese', 'japan',
    'region', 'locale', '日本語', '日本', '地域', 'リージョン', 'ディスク'
  ].some(marker => text.indexOf(marker) >= 0);
}
function hookMessageBoxes(module) {
  if (messageHooked || module.name.toLowerCase() !== 'user32.dll') return;
  messageHooked = true;
  for (const [name, wide] of [['MessageBoxA', false], ['MessageBoxW', true]]) {
    Interceptor.attach(module.getExportByName(name), {
      onEnter(args) {
        if ((!captured && installationEvidence.length === 0) || capturedMain) return;
        try {
          const text = describeText(args[1], wide);
          const caption = describeText(args[2], wide);
          const main = Process.mainModule;
          const base = main.base;
          const nt = base.add(base.add(0x3c).readU32());
          if (nt.readU32() !== 0x4550 || nt.add(24).readU16() !== 0x10b) return;
          const size = nt.add(0x50).readU32();
          if (size < 0x1000 || size > maxModuleSize) return;
          const ret = this.returnAddress;
          if (ret.compare(base.add(6)) < 0 || ret.compare(base.add(size)) >= 0) return;
          // Observe only a bounded window around the known failed disc
          // check. The message text is diagnostic; Japanese builds vary it.
          const nearby = ret.sub(base).toUInt32() >= 0xc00000 &&
            ret.sub(base).toUInt32() < 0x10000000;
          if (!nearby && !hasDiscMarker(text.lower) && !hasDiscMarker(caption.lower)) return;
          capturedMain = true;
          const image = snapshotExecutableSections(base, size, nt);
          send({
            event: 'main_disc_evidence',
            base: base.toString(),
            return_rva: ret.sub(base).toUInt32(),
            api: name,
            message: text.text,
            caption: caption.text,
            installation: installationEvidence
          }, image);
          recv('finish', function () {}).wait();
        } catch (error) {
          if (capturedMain) send({event: 'disc_error', message: String(error)});
        }
      }
    });
  }
}
Process.attachModuleObserver({
  onAdded(module) {
    hookMessageBoxes(module);
    hookRegistry(module);
  }
});
// Frida injection commonly happens after user32 and the registry API DLLs are
// already loaded. The observer above handles future loads; enumerate the
// current set as well so both paths install the same hooks.
for (const module of Process.enumerateModules()) {
  hookMessageBoxes(module);
  hookRegistry(module);
}
send({event: 'ready'});
