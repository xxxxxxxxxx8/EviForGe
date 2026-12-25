const find = id => document.getElementById(id);
const frame = document.querySelector('iframe');
const id = crypto.randomUUID().slice(0, 8);
const TROUBLE = {
  blocked: 'This window blocks service workers, and the demo needs one. Try a normal window instead of a private one.',
  download: 'The program did not arrive completely. Check your connection or your blocker, then reload.',
  python: 'The program does not start in this browser. Try a current version of Firefox, Chrome, Edge or Safari.',
  broken: 'The demo has stopped. Most likely a file was too large for the memory of a browser tab. Reload to start afresh.',
};
let python;

const say = text => { find('step').textContent = text; };

function fail(reason, why = '') {
  python?.terminate();
  frame.hidden = true;
  find('start').hidden = false;
  find('start').classList.add('failed');
  say(`${TROUBLE[reason]} ${why}`);
}

/** Somebody who was here before still has the service worker of that day, and it may speak another language. So wait for the one that belongs to this page. */
async function serve() {
  const { installing, waiting, active } = await navigator.serviceWorker.register(`sw.js?${import.meta.url.split('/').at(-2)}`);
  const ours = installing ?? waiting ?? active;
  await new Promise((done, stop) => {
    const look = () => ours.state === 'activated' ? done() : ours.state === 'redundant' && stop(new TypeError('some files are missing'));
    ours.onstatechange = look;
    look();
  });
}

async function start() {
  if (!navigator.serviceWorker) return fail('blocked');
  const served = serve();
  python = new Worker(new URL('worker.js', import.meta.url), { type: 'module', name: id });
  python.onerror = event => fail('python', event.message);
  python.onmessage = async ({ data }) => {
    if (data.total) say(data.arrived < data.total ? `${(data.arrived / 1e6).toFixed(1)} of ${(data.total / 1e6).toFixed(1)} MB` : 'Starting Python');
    if (data.preparing) say('Laying out the evidence');
    if (data.trouble) fail(data.trouble, data.why);
    if (data.first) {
      await served;
      frame.src = data.first;
    }
  };

  navigator.serviceWorker.onmessage = ({ data, ports: [port] }) => {
    port.postMessage(data.id === id);
    if (data.id === id) python.postMessage(null, [port]);
  };
  await served;
}

frame.addEventListener('load', () => {
  const { pathname } = frame.contentWindow.location;
  if (!pathname.includes(`/run/${id}/`)) return;
  find('start').hidden = true;
  frame.hidden = false;
  document.body.classList.toggle('signed-out', pathname.endsWith('/web/login'));
});

start().catch(error => fail(error.name === 'TypeError' ? 'download' : 'blocked', error.message));
