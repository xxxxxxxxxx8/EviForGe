/* The front page: fetches the program in the background, shows how far it is, and steps aside when the case opens. */
const find = id => document.getElementById(id);
const page = document.documentElement, body = document.body;
const id = crypto.randomUUID().slice(0, 8);
const title = document.title;
const TROUBLE = {
  blocked: ['This window does not allow the demo', 'It needs a service worker, a small helper that browsers switch off in some private windows and wherever cookies are blocked. Open this page in a normal window or in another browser.'],
  download: ['The program did not arrive completely', 'The connection may have dropped. What is already here is kept, so the next try has less to fetch.'],
  python: ['The program does not start in this browser', 'Try again. If that does not help, use a current version of Firefox, Chrome, Edge or Safari.'],
  broken: ['The demo has stopped', 'Most likely a file was too large for the memory of a browser tab. The case can start afresh, but files and notes you added are gone.'],
};
let worker, frame, button, slow, served, ready = false, begun = false, wanted = history.state === 'case';
const usual = `${wanted ? 'You reloaded the page, so the case started afresh. ' : ''}Files you add stay on this computer. Closing the tab deletes everything.`;

const say = text => { find('state').textContent = text; };
const tell = (text = usual) => { find('news').textContent = frame.contentWindow.location.pathname.endsWith('/web/login') ? 'You are signed out. The name and the password are both demo.' : text; };

function trouble(reason, why = '') {
  if (body.dataset.state === 'trouble' && reason !== 'blocked') return;
  worker?.terminate();
  if (body.dataset.view === 'case') show('front');
  const [heading, advice, details] = find('trouble').querySelectorAll('h2, p');
  [heading.textContent, advice.textContent] = TROUBLE[reason];
  details.textContent = why && `The browser says: ${why}`;
  find('again').hidden = reason === 'blocked';
  find('trouble').hidden = false;
  body.dataset.state = 'trouble';
}

function measure(arrived, total) {
  const ruler = find('loading'), marks = ruler.querySelector('.marks'), here = Math.round(arrived / 1e5) / 10, whole = Math.round(total / 1e5) / 10;
  if (!marks.hasChildNodes()) {
    ruler.style.setProperty('--total', total / 1e6);
    for (let number = 0; number <= whole; number++) {
      const mark = document.createElement('span');
      mark.textContent = number + 1 > whole ? `${whole} MB` : number;
      mark.style.setProperty('--at', number / total * 1e6);
      marks.append(mark);
    }
  }
  ruler.style.setProperty('--done', arrived / total);
  ruler.querySelector('text').textContent = Math.floor(here);
  ruler.setAttribute('aria-valuenow', Math.round(arrived / total * 100));
  say(arrived < total ? `${here.toFixed(1)} of ${whole.toFixed(1)} MB` : 'Starting Python');
}

function change(view) {
  body.dataset.view = view;
  frame.inert = view === 'front';
  document.title = view === 'front' ? title : frame.contentDocument.title;
  (view === 'front' ? find('open') : frame).focus({ preventScroll: true });
}

function show(view) {
  if (view === body.dataset.view) return;
  const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
  calm || !document.startViewTransition ? change(view) : document.startViewTransition(() => change(view));
}

function enter() {
  wanted = true;
  if (!worker) begin();
  if (!ready) {
    find('open').textContent = 'Opening';
    return;
  }
  find('open').textContent = 'Back to the case';
  if (history.state !== 'case') history.pushState('case', '');
  show('case');
  if (begun) return;
  begun = true;
  button.click();
  // From now on this tab holds a case that somebody could lose.
  for (const link of document.links) link.target = '_blank';
}

/** The case is ready when the program has drawn the six exhibits and offers to examine them. */
function drawn() {
  return new Promise(done => {
    const look = () => { if (!button.hidden) done(); };
    new MutationObserver(look).observe(button, { attributes: true });
    look();
  });
}

const told = {
  arrived: ({ arrived, total }) => measure(arrived, total),
  preparing: () => say('Laying out the evidence'),
  async first({ first }) {
    await served;
    frame = Object.assign(document.createElement('iframe'), { title: 'EviForge', inert: true, src: first + (sessionStorage.getItem('view') ?? '') });
    frame.onload = async () => {
      tell();
      if (body.dataset.view === 'case') document.title = frame.contentDocument.title;
      if (ready) return;
      button = frame.contentDocument.getElementById('runPipelineBtn');
      if (!button) return trouble('python', 'the page of the case did not come');
      await drawn();
      ready = true;
      body.dataset.state = 'ready';
      say('Ready');
      const seen = [...document.querySelectorAll('.workspace img')].find(picture => picture.offsetParent);
      caches.open('eviforge').then(cache => cache.add(seen.currentSrc)).catch(() => {});
      if (wanted) enter();
    };
    find('case').append(frame);
  },
  trouble: ({ trouble: reason, why }) => trouble(reason, why),
  doing({ doing }) {
    clearTimeout(slow);
    if (doing) slow = setTimeout(() => tell(`Reading ${doing.file} with the module ${doing.module}. A browser tab does one thing at a time, so pages wait until this is done.`), 2500);
    else tell();
  },
};

/** Somebody who was here before still has the service worker of that day, and it may speak another language. So wait for the one that belongs to this page. */
async function serve() {
  const { installing, waiting, active } = await navigator.serviceWorker.register(`sw.js?${import.meta.url.split('/').at(-2)}`);
  const ours = installing ?? waiting ?? active;
  // A forced reload leaves the service worker out, in Firefox even for the case inside. An ordinary one brings it back.
  const forced = ours === active && !navigator.serviceWorker.controller;
  if (!forced) sessionStorage.removeItem('reloaded');
  else if (!sessionStorage.getItem('reloaded')) {
    sessionStorage.setItem('reloaded', 'yes');
    location.reload();
  }
  await new Promise((done, stop) => {
    const look = () => ours.state === 'activated' ? done() : ours.state === 'redundant' && stop(new TypeError('some files are missing'));
    ours.onstatechange = look;
    look();
  });
}

function begin() {
  if (!navigator.serviceWorker) return trouble('blocked');
  navigator.serviceWorker.onmessage = ({ data, ports: [port] }) => {
    port.postMessage(data.id === id);
    if (data.id === id) worker.postMessage(null, [port]);
  };
  served = serve();
  served.catch(error => trouble(error.name === 'TypeError' ? 'download' : 'blocked', error.message));
  worker = new Worker(new URL('worker.js', import.meta.url), { type: 'module', name: id });
  worker.onerror = event => trouble('python', event.message);
  worker.onmessage = ({ data }) => { for (const [name, about] of Object.entries(told)) if (name in data) about(data); };
}

const nameLight = () => { find('light').textContent = page.dataset.light === 'off' ? 'Turn the light on' : 'Turn the light off'; };
find('light').onclick = () => {
  page.dataset.light = page.dataset.light === 'off' ? 'on' : 'off';
  nameLight();
  localStorage.setItem('eviforge_light', page.dataset.light);
};
addEventListener('storage', ({ key, newValue }) => {
  if (key !== 'eviforge_light') return;
  page.dataset.light = newValue;
  nameLight();
});
nameLight();

find('open').onclick = enter;
find('workspace').onclick = () => { if (body.dataset.state !== 'trouble') enter(); };
find('again').onclick = () => location.reload();
find('back').onclick = () => {
  history.pushState('front', '');
  show('front');
};
addEventListener('popstate', ({ state }) => { if (ready) show(state ?? 'front'); });
addEventListener('pagehide', () => {
  const place = frame?.contentWindow.location;
  if (place) sessionStorage.setItem('view', place.pathname.includes('/web/cases/') ? place.hash : '');
});

if (navigator.connection?.saveData && !wanted) say('Loads 8 MB when you open it');
else begin();
if (wanted) find('open').textContent = 'Opening';
