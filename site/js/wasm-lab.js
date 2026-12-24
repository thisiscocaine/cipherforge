(() => {
  const $ = (selector) => document.querySelector(selector);
  let bytes = null, moduleExports = [];
  const status = (text, good = false) => {
    $('#moduleStatus').textContent = text;
    $('#moduleStatus').classList.toggle('tag-green', good);
  };
  const output = (text) => { $('#runOutput').textContent = text; };

  function disposableWorker(payload, timeoutMs = 2500) {
    return new Promise((resolve, reject) => {
      const worker = new Worker('/js/wasm-worker.js');
      let finished = false;
      const finish = (error, data) => {
        if (finished) return;
        finished = true;
        clearTimeout(timer);
        worker.terminate();
        if (error) reject(error); else resolve(data);
      };
      const timer = setTimeout(() => finish(new Error(`Worker terminated after ${timeoutMs} ms.`)), timeoutMs);
      worker.onmessage = (event) => {
        const data = event.data || {};
        if (data.mode === 'error') finish(new Error(data.error || 'Worker rejected the module.'));
        else finish(null, data);
      };
      worker.onerror = () => finish(new Error('Disposable worker failed.'));
      const transferable = payload.bytes.slice(0);
      worker.postMessage({ ...payload, bytes: transferable }, [transferable]);
    });
  }

  async function inspect(buffer, label) {
    if (buffer.byteLength > 1024 * 1024) throw new Error('Module exceeds the 1 MiB limit.');
    const result = await disposableWorker({ mode: 'inspect', bytes: buffer });
    moduleExports = Array.isArray(result.exports) ? result.exports : [];
    bytes = buffer.slice(0);
    $('#exportList').textContent = `Loaded: ${label}\nTotal function exports: ${moduleExports.length}\nImports: 0 (required)\nMemory: <=16 MiB, tables/start functions disabled`;
    const select = $('#functionSelect');
    select.replaceChildren(...moduleExports.map((item) => {
      const option = document.createElement('option');
      option.value = item.name;
      option.textContent = item.name;
      return option;
    }));
    select.disabled = !moduleExports.length;
    $('#argsInput').disabled = !moduleExports.length;
    $('#runButton').disabled = !moduleExports.length;
    status('MODULE LOADED', true);
    output('Ready. Select an exported function and provide signed 32-bit integer arguments.');
  }

  async function loadSample() {
    try {
      status('LOADING');
      const response = await fetch('/assets/starter.wasm', { cache: 'no-store' });
      if (!response.ok) throw new Error('Bundled sample could not be loaded.');
      await inspect(await response.arrayBuffer(), 'starter.wasm');
    } catch (error) {
      status('LOAD FAILED');
      output(error.message);
    }
  }

  $('#wasmFile').addEventListener('change', async (event) => {
    const file = event.target.files?.[0];
    if (!file) return;
    try {
      status('INSPECTING IN ISOLATED WORKER');
      await inspect(await file.arrayBuffer(), file.name);
    } catch (error) {
      bytes = null;
      moduleExports = [];
      status('REJECTED');
      output(error.message);
      $('#runButton').disabled = true;
      $('#functionSelect').disabled = true;
      $('#argsInput').disabled = true;
    }
  });

  $('#loadSample').addEventListener('click', loadSample);
  $('#clearButton').addEventListener('click', () => output('Output cleared.'));
  $('#runButton').addEventListener('click', async () => {
    if (!bytes) return;
    const name = $('#functionSelect').value;
    const raw = $('#argsInput').value.trim();
    const args = raw === '' ? [] : raw.split(',').map((item) => Number(item.trim()));
    if (args.some((value) => !Number.isFinite(value) || !Number.isInteger(value) || Math.abs(value) > 2147483647)) {
      output('Arguments must be signed 32-bit integers.');
      return;
    }
    $('#runButton').disabled = true;
    output('Compiling and running in a disposable Worker…');
    try {
      const result = await disposableWorker({ mode: 'run', bytes, name, args });
      output(`Function: ${name}\nArguments: ${args.join(', ') || '(none)'}\nResult: ${result.result}\nElapsed: ${result.elapsedMs} ms`);
    } catch (error) {
      output(`Execution stopped: ${error.message}`);
    } finally {
      $('#runButton').disabled = false;
    }
  });

  loadSample();
})();
