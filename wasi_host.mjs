// ∴³ WASM 宿主：手动提供 WASI fd_write，实例化并调用 _start
import fs from 'node:fs';
const m = new WebAssembly.Module(fs.readFileSync(process.argv[2]));
const mem = { current: null };
const imports = { wasi_snapshot_preview1: {
  fd_write(fd, iovs, iovsLen, nwritten) {
    const dv = new DataView(mem.current.buffer);
    const ptr = dv.getUint32(iovs, true), len = dv.getUint32(iovs + 4, true);
    const bytes = new Uint8Array(mem.current.buffer, ptr, len);
    process.stdout.write(Buffer.from(bytes));
    dv.setUint32(nwritten, len, true);
    return 0;
  }
}};
const ins = new WebAssembly.Instance(m, imports);
mem.current = ins.exports.memory;
ins.exports._start();
