const find = id => document.getElementById(id);
const frame = document.querySelector('iframe');
const id = crypto.randomUUID().slice(0, 8);
const address = `${new URL('.', location).pathname}run/${id}`;

function fail(why) {
  find('start').classList.add('failed');
  find('step').textContent = why;
}

async function start() {
  if (!navigator.serviceWorker) {
    return fail('This window blocks service workers, and the demo needs one. Try a normal window instead of a private one.');
  }
  await navigator.serviceWorker.register('sw.js');
  await navigator.serviceWorker.ready;

  const python = new Worker('worker.js', { type: 'module' });
  python.onerror = () => fail('Python could not be downloaded. Check your connection or your blocker, then reload.');
  python.onmessage = ({ data }) => {
    if (data.step) find('step').textContent = data.step;
    if (data.failed) fail(data.failed);
    if (data.ready) {
      localStorage.setItem('eviforge_access_token', data.ready.token);
      frame.src = data.ready.page;
    }
  };
  python.postMessage({ address });

  navigator.serviceWorker.onmessage = ({ data, ports: [port] }) => {
    if (data.id === id) python.postMessage(data, [port, data.body]);
    else port.postMessage(null);
  };
}

frame.addEventListener('load', () => {
  const { pathname } = frame.contentWindow.location;
  if (!pathname.startsWith(address)) return;
  find('start').hidden = true;
  frame.hidden = false;
  document.body.classList.toggle('signed-out', pathname.endsWith('/web/login'));
});

start().catch(error => fail(error.message));
