import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { performance } from 'node:perf_hooks';

const workerSource = fs.readFileSync(new URL('../site/js/wasm-worker.js', import.meta.url), 'utf8');
const sample = fs.readFileSync(new URL('../site/assets/starter.wasm', import.meta.url));

async function invokeWorker(bytes, name = 'add', args = [19, 23]) {
  let result;
  const self = { postMessage: (data) => { result = data; } };
  vm.runInNewContext(workerSource, { self, performance, WebAssembly, Uint8Array, ArrayBuffer, Error, Math });
  const copy = Uint8Array.from(bytes);
  await self.onmessage({ data: { mode: 'run', bytes: copy.buffer, name, args } });
  return result;
}

test('bounded starter WASM executes successfully in the disposable worker', async () => {
  const result = await invokeWorker(sample);
  assert.equal(result.mode, 'run');
  assert.equal(result.result, '42');
});

test('WASM worker rejects a module whose declared memory maximum exceeds 16 MiB', async () => {
  const mutated = Uint8Array.from(sample);
  let offset = 8;
  let payloadStart = -1;
  while (offset < mutated.length) {
    const id = mutated[offset++];
    let length = 0, shift = 0;
    while (true) {
      const byte = mutated[offset++];
      length |= (byte & 0x7f) << shift;
      shift += 7;
      if ((byte & 0x80) === 0) break;
    }
    if (id === 5) { payloadStart = offset; break; }
    offset += length;
  }
  assert.ok(payloadStart >= 0, 'sample must declare memory');
  // Memory section layout: count, flags, initial-pages, maximum-pages (ULEB128).
  assert.equal(mutated[payloadStart], 1);
  assert.equal(mutated[payloadStart + 1], 1);
  assert.equal(mutated[payloadStart + 3], 0x80);
  assert.equal(mutated[payloadStart + 4], 0x02); // 256 pages
  mutated[payloadStart + 4] = 0x04; // 512 pages
  const result = await invokeWorker(mutated);
  assert.equal(result.mode, 'error');
  assert.match(result.error, /remain <=16 MiB/);
});
