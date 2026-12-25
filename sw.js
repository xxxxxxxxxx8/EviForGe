/* Passes everything under run/ on to the Python in the tab it belongs to, and keeps the files of this site for the next visit. */
const files = ["404.html", "f55d14aed7/page.js", "f55d14aed7/static/app.css", "f55d14aed7/static/fonts/barlow-medium.woff2", "f55d14aed7/static/fonts/barlow-regular.woff2", "f55d14aed7/static/fonts/barlow-semibold.woff2", "f55d14aed7/static/fonts/barlowcondensed-semibold.woff2", "f55d14aed7/static/icon.svg", "f55d14aed7/static/js/base.js", "f55d14aed7/static/js/case.js", "f55d14aed7/static/js/case/card.js", "f55d14aed7/static/js/case/custody.js", "f55d14aed7/static/js/case/exhibits.js", "f55d14aed7/static/js/case/files.js", "f55d14aed7/static/js/case/findings.js", "f55d14aed7/static/js/case/here.js", "f55d14aed7/static/js/case/links.js", "f55d14aed7/static/js/case/scale.js", "f55d14aed7/static/js/case/search.js", "f55d14aed7/static/js/case/timeline.js", "f55d14aed7/static/js/case/watchlist.js", "f55d14aed7/static/js/cases.js", "f55d14aed7/static/js/enter.js", "f55d14aed7/static/js/help.js", "f55d14aed7/static/js/job.js", "f55d14aed7/static/js/privacy.js", "f55d14aed7/static/js/settings.js", "f55d14aed7/static/js/theme.js", "f55d14aed7/style.css", "f55d14aed7/worker.js", "index.html", "python-314.0.8/pyodide.asm.mjs", "python-314.0.8/pyodide.mjs"]; // pack.py fills in what every visit needs
const later = ["python-314.0.8/pyodide.asm.wasm", "f55d14aed7/python.zip", "f55d14aed7/eviforge.zst", "f55d14aed7/readers.zst", "f55d14aed7/pictures/bench-phone.webp", "f55d14aed7/pictures/bench.webp", "f55d14aed7/pictures/darkroom-phone.webp", "f55d14aed7/pictures/darkroom.webp", "f55d14aed7/static/fonts/LICENCE.txt", "f55d14aed7/licences.txt"]; // and what the page and its worker keep by themselves, once they have it
const home = new URL('./', location).href;
const MOST = 50;

oninstall = event => {
  skipWaiting();
  // The pages have no version in their address, so an old copy has to be ruled out.
  event.waitUntil(caches.open('eviforge').then(cache => cache.addAll(files.map(name => new Request(name, { cache: name.includes('/') ? 'default' : 'no-cache' })))));
};

onactivate = event => event.waitUntil((async () => {
  await clients.claim();
  const cache = await caches.open('eviforge'), current = new Set([...files, ...later].map(name => home + name));
  for (const { url } of await cache.keys()) if (!current.has(url)) await cache.delete(url);
})());

onfetch = event => {
  const { request } = event;
  if (!request.url.startsWith(home)) return;
  const [, id, path = '/'] = request.url.slice(home.length).match(/^run\/(\w+)(\/[^#]*)?/) ?? [];
  if (id) event.respondWith(ask(request, id, path));
  else if (request.mode === 'navigate') event.respondWith(fetch(request.url, { cache: 'no-cache' }).catch(() => caches.match('index.html')));
  else if (request.method === 'GET') event.respondWith(caches.match(request).then(kept => kept ?? fetch(request)));
};

/** Every open tab hears the name. The one that carries it hands over a line to its Python, the others say no, and a tab that sleeps says nothing. */
async function reach(id) {
  const tabs = (await clients.matchAll({ type: 'window', includeUncontrolled: true })).filter(({ url }) => !url.includes('/run/'));
  return Promise.any(tabs.map(tab => new Promise((found, not) => {
    const { port1, port2 } = new MessageChannel();
    port1.onmessage = ({ data }) => data ? found(port1) : not();
    tab.postMessage({ id }, [port2]);
    setTimeout(not, 5000);
  }))).catch(() => {});
}

const refuse = (status, detail) => Response.json({ detail }, { status });

async function ask(request, id, path) {
  const sent = ['GET', 'HEAD'].includes(request.method) ? null : await request.blob();
  if (sent?.size > MOST * 1e6) return refuse(413, `this demo takes files up to ${MOST} MB, because a browser tab has little memory. EviForge on your own computer takes larger ones.`);
  const port = await reach(id);
  if (!port && request.mode === 'navigate') {
    const page = await (await caches.match('404.html')).text();
    return new Response(page.replaceAll('/EviForGe/', new URL(home).pathname), { status: 404, headers: { 'content-type': 'text/html; charset=utf-8' } });
  }
  if (!port) return refuse(503, 'The tab with this demo is closed or asleep.');
  const question = { method: request.method, path, headers: [...request.headers], body: await sent?.arrayBuffer() };
  const { status, headers, body } = await new Promise(done => {
    port.onmessage = ({ data }) => done(data);
    port.postMessage(question, question.body ? [question.body] : []);
  });
  return headers.location ? Response.redirect(new URL(headers.location, home), status) : new Response([204, 304].includes(status) ? null : body, { status, headers });
}
