/* Python and EviForge run in here. Questions come from the service worker, and waiting jobs are done in between. */
const sizes = [["pyodide.asm.mjs", [1250259, 259941]], ["pyodide.asm.wasm", [9597892, 3528860]], ["python.zip", [883956, 883956]], ["eviforge.zst", [3767421, 3767421]]]; // pack.py fills in how large each file is and how much of it travels
const known = Object.fromEntries(sizes);
const total = sizes.reduce((sum, [, [, sent]]) => sum + sent, 0);
const place = name => new URL(name.startsWith('pyodide') ? `../python-314.0.8/${name}` : name, import.meta.url).href;
const plainFetch = self.fetch.bind(self);
let arrived = 0, asked = 0, working = false, miss, python, program, readers;
/** Ends the waiting as soon as a file fails to come. Pyodide itself would wait forever. */
const missing = new Promise((_, stop) => { miss = (name, error) => stop(Object.assign(new Error(`${name}: ${error.message ?? error}`), { trouble: 'download' })); });

function come(bytes) {
  arrived += bytes;
  if (bytes) postMessage({ arrived, total });
}

/** Take a file from the cache or from the site. What the browser already has is handed over untouched, so that it can reuse the code it compiled before. */
async function bring(name) {
  const [size, sent] = known[name] ?? [1, 0];
  const kept = await caches.match(place(name));
  if (kept) {
    come(sent);
    return kept;
  }
  const reply = await plainFetch(place(name), { cache: 'no-cache' }).catch(error => error);
  if (!reply.ok) return miss(name, reply.status ?? reply);
  const cache = await caches.open('eviforge');
  cache.put(place(name), reply.clone()).catch(error => { if (error.name !== 'QuotaExceededError') miss(name, error); });
  const count = new TransformStream({ transform(part, out) { come(part.length / size * sent); out.enqueue(part); } });
  return new Response(reply.body.pipeThrough(count), reply);
}

const code = name => import(`../python-314.0.8/${name}`).catch(error => miss(name, error));

async function open(name, pack) {
  const data = await (await pack).arrayBuffer();
  python.pyimport('unpack').unpack(new Uint8Array(data), name);
}

async function begin() {
  postMessage({ arrived, total });
  const early = Object.fromEntries(['pyodide.asm.wasm', 'python.zip'].map(name => [place(name), bring(name)]));
  const pack = bring('eviforge.zst');
  const engine = code('pyodide.asm.mjs');
  engine.then(() => come(known['pyodide.asm.mjs'][1]));
  self.fetch = (address, options) => early[address] ?? plainFetch(address, options);
  const { loadPyodide } = await code('pyodide.mjs');
  python = await loadPyodide({
    indexURL: place('pyodide').replace(/pyodide$/, ''), stdLibURL: place('python.zip'), createPyodideModule: (await engine).default,
    lockFileContents: { info: { abi_version: '2026_0' }, packages: {} },
  });
  await open('eviforge', pack);
  postMessage({ preparing: true });
  program = python.pyimport('browser');
  const site = new URL('.', import.meta.url).pathname.slice(0, -1);
  const first = await program.start(`${site.slice(0, site.lastIndexOf('/'))}/run/${self.name}`, site);
  readers = open('readers', bring('readers.zst')).catch(() => {});
  return first;
}

/** Let the page have its answers before the next job. A long file would keep it waiting for minutes otherwise. */
async function breathe(time) {
  do await new Promise(next => { setTimeout(next, time); }); while (asked);
}

async function work(pause) {
  if (working) return;
  working = true;
  await breathe(pause);
  for (let job; (job = program.waiting()?.toJs()); await breathe(0)) {
    const [number, module, file] = job;
    postMessage({ doing: { module, file } });
    program.work(number);
  }
  working = false;
  postMessage({ doing: null });
}

async function answer({ method, path, headers, body }, port) {
  await started;
  if (method === 'POST') await readers;
  asked++;
  const reply = await program.answer(method, path, JSON.stringify(headers), python.toPy(new Uint8Array(body ?? 0)));
  const [status, about, content] = reply.toJs();
  reply.destroy();
  port.postMessage({ status, headers: JSON.parse(about), body: content }, [content.buffer]);
  asked--;
  // The page asks for the marker of a new file as soon as the file is stored.
  if (method === 'POST') await work(path.endsWith('/upload') ? 100 : 0);
}

const inWords = error => String(error.message ?? error).trim().split('\n').at(-1);
const started = Promise.race([begin(), missing]);
started.then(first => postMessage({ first }), error => postMessage({ trouble: error.trouble ?? 'python', why: inWords(error) }));

onmessage = ({ ports: [port] }) => {
  port.onmessage = ({ data }) => answer(data, port).catch(error => postMessage({ trouble: 'broken', why: inWords(error) }));
};
