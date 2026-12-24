import { loadPyodide } from 'https://cdn.jsdelivr.net/pyodide/v314.0.8/full/pyodide.mjs';

const lastLine = error => String(error).trim().split('\n').at(-1);

async function start(address) {
  const [python, archive] = await Promise.all([
    loadPyodide({ packages: ['fastapi', 'sqlalchemy'] }),
    fetch('app.zip').then(reply => reply.arrayBuffer()),
  ]);
  python.unpackArchive(archive, 'zip', { extractDir: '/app' });
  python.runPython('import sys; sys.path.insert(0, "/app")');
  postMessage({ step: 'Putting on gloves' });
  const app = python.pyimport('browser');
  postMessage({ step: 'Hashing the evidence' });
  postMessage({ ready: JSON.parse(await app.start(address)) });
  return app.answer;
}

const { promise: app, resolve } = Promise.withResolvers();

onmessage = async ({ data, ports: [port] }) => {
  if (data.address) {
    resolve(start(data.address));
    return app.catch(error => postMessage({ failed: lastLine(error) }));
  }
  try {
    const found = await (await app)(data.method, data.path, JSON.stringify(data.headers), new Uint8Array(data.body));
    const [status, headers, content] = found.toJs();
    found.destroy();
    port.postMessage({ status, headers: JSON.parse(headers), body: content });
  } catch (error) {
    port.postMessage({ status: 500, headers: { 'content-type': 'text/plain' }, body: lastLine(error) });
  }
};
