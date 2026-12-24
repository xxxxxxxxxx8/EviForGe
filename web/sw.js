// Every address under run/<id>/ belongs to one open tab. This asks that tab's Python for the answer.
const home = new URL(registration.scope);

addEventListener('install', () => skipWaiting());
addEventListener('activate', event => event.waitUntil(clients.claim()));

addEventListener('fetch', event => {
  const { origin, pathname } = new URL(event.request.url);
  const [address, id] = pathname.match(/^.*?\/run\/(\w+)(?=\/)/) ?? [];
  if (id && origin === home.origin && pathname.startsWith(`${home.pathname}run/`)) {
    event.respondWith(answer(id, address, event.request));
  }
});

async function answer(id, address, request) {
  const { pathname, search } = new URL(request.url);
  const question = {
    id,
    method: request.method,
    path: pathname.slice(address.length) + search,
    headers: [...request.headers],
    body: await request.arrayBuffer(),
  };
  const tabs = (await clients.matchAll({ type: 'window', includeUncontrolled: true }))
    .filter(({ url }) => !url.startsWith(`${home}run/`));
  const reply = await Promise.any(tabs.map(tab => ask(tab, question))).catch(() => null);
  if (!reply) return Response.redirect(home);
  if (reply.headers.location) return Response.redirect(new URL(reply.headers.location, home), reply.status);
  const { status, headers } = reply;
  return new Response([204, 304].includes(status) ? null : reply.body, { status, headers });
}

function ask(tab, question) {
  const { port1, port2 } = new MessageChannel();
  return new Promise((resolve, reject) => {
    port1.onmessage = ({ data }) => (data ? resolve(data) : reject());
    tab.postMessage(question, [port2]);
  });
}
