/*
 * Disposable, capability-free browser WASM worker.
 * This is a bounded educational runner, not a VM security boundary.
 */
function readU32Leb(bytes, state, end) {
  let value = 0, shift = 0;
  while (state.offset < end && shift <= 28) {
    const byte = bytes[state.offset++];
    value |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return value >>> 0;
    shift += 7;
  }
  throw new Error('Malformed WebAssembly section length.');
}

function enforceWasmLimits(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength < 8 || bytes.byteLength > 1024 * 1024) {
    throw new Error('Invalid WASM file or 1 MiB file-size limit exceeded.');
  }
  if (bytes[0] !== 0 || bytes[1] !== 0x61 || bytes[2] !== 0x73 || bytes[3] !== 0x6d ||
      bytes[4] !== 1 || bytes[5] !== 0 || bytes[6] !== 0 || bytes[7] !== 0) {
    throw new Error('Invalid WebAssembly magic or version.');
  }

  let offset = 8, memoryCount = 0;
  while (offset < bytes.length) {
    const sectionId = bytes[offset++];
    const state = { offset };
    const sectionLength = readU32Leb(bytes, state, bytes.length);
    offset = state.offset;
    const sectionEnd = offset + sectionLength;
    if (sectionEnd > bytes.length) throw new Error('Malformed WebAssembly section bounds.');

    // The lab needs neither indirect function tables nor automatic start functions.
    if (sectionId === 4) throw new Error('Rejected: WebAssembly tables are not enabled in this lab.');
    if (sectionId === 8) throw new Error('Rejected: WebAssembly start functions are not enabled.');

    if (sectionId === 5) {
      const cursor = { offset };
      const count = readU32Leb(bytes, cursor, sectionEnd);
      memoryCount += count;
      if (memoryCount > 1) throw new Error('Rejected: at most one linear memory is allowed.');
      for (let i = 0; i < count; i++) {
        const flags = readU32Leb(bytes, cursor, sectionEnd);
        // Require a non-shared, 32-bit memory with an explicit maximum.
        if (flags !== 1) throw new Error('Rejected: memory must be 32-bit, unshared and explicitly bounded.');
        const minimumPages = readU32Leb(bytes, cursor, sectionEnd);
        const maximumPages = readU32Leb(bytes, cursor, sectionEnd);
        if (minimumPages > 64 || maximumPages > 256 || maximumPages < minimumPages) {
          throw new Error('Rejected: WASM memory must start at <=4 MiB and remain <=16 MiB.');
        }
      }
      if (cursor.offset !== sectionEnd) throw new Error('Malformed WebAssembly memory section.');
    }
    offset = sectionEnd;
  }
}

self.onmessage = async (event) => {
  const started = performance.now();
  try {
    const { mode, bytes, name, args } = event.data || {};
    if (!(bytes instanceof ArrayBuffer) || bytes.byteLength > 1024 * 1024) throw new Error('Invalid module or file size limit exceeded.');
    const view = new Uint8Array(bytes);
    enforceWasmLimits(view);
    const module = await WebAssembly.compile(bytes);
    const imports = WebAssembly.Module.imports(module);
    if (imports.length) throw new Error('Rejected: host imports are not permitted.');

    if (mode === 'inspect') {
      const exports = WebAssembly.Module.exports(module).filter((item) => item.kind === 'function');
      self.postMessage({ mode: 'inspect', exports, elapsedMs: Math.round((performance.now() - started) * 100) / 100 });
      return;
    }

    if (mode !== 'run') throw new Error('Unknown worker operation.');
    if (typeof name !== 'string' || !Array.isArray(args) || args.length > 32 ||
        args.some((value) => !Number.isInteger(value) || !Number.isFinite(value) || Math.abs(value) > 2147483647)) {
      throw new Error('Invalid function or argument list.');
    }
    const fnExports = WebAssembly.Module.exports(module).filter((item) => item.kind === 'function');
    if (!fnExports.some((item) => item.name === name)) throw new Error('Selected function export does not exist.');
    const instance = await WebAssembly.instantiate(module, {});
    const fn = instance.exports[name];
    if (typeof fn !== 'function') throw new Error('Selected export is not callable.');
    const result = fn(...args);
    self.postMessage({ mode: 'run', result: typeof result === 'bigint' ? `${result}n` : String(result), elapsedMs: Math.round((performance.now() - started) * 100) / 100 });
  } catch (error) {
    self.postMessage({ mode: 'error', error: error?.message || 'Execution failed.' });
  }
};
