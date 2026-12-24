const page = document.documentElement;
export const base = page.dataset.root.slice(0, -'/web'.length);
export const mayEdit = ['admin', 'analyst'].includes(page.dataset.role);
export const isAdmin = page.dataset.role === 'admin';
export const find = id => document.getElementById(id);
export const LEVELS = ['critical', 'high', 'medium', 'low'];

export class Refused extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

function inWords(detail) {
  if (Array.isArray(detail)) return detail.map(({ loc, msg }) => `${loc.at(-1)}: ${msg}`).join(', ');
  return typeof detail === 'object' ? detail?.hint ?? detail?.error : detail;
}

export async function api(path, { method = 'GET', json, body } = {}) {
  const headers = json === undefined ? {} : { 'content-type': 'application/json' };
  const reply = await fetch(`${base}/api${path}`, { method, headers, body: json === undefined ? body : JSON.stringify(json) }).catch(() => {
    throw new Refused('The server does not answer. Is EviForge still running?', 0);
  });
  if (reply.status === 401 && page.dataset.user) go('/web/login', true);
  if (reply.status === 428) go('/web/ack', true);
  const told = await reply.json().catch(() => null);
  if (!reply.ok) throw new Refused(inWords(told?.detail) ?? `The server answered with error ${reply.status}`, reply.status);
  return told;
}

/** Open another page of EviForge, and come back here afterwards if asked to. */
export function go(path, back = false) {
  const here = location.pathname.slice(base.length) + location.search + location.hash;
  location.assign(base + path + (back ? `?next=${encodeURIComponent(here)}` : ''));
}

/** Build an element. Texts are always texts, so a file name can never become part of the page. */
export function make(tag, about = {}, ...inside) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(about)) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith('on')) node.addEventListener(name.slice(2), value);
    else if (name === 'data') Object.assign(node.dataset, value);
    else if (name === 'vars') Object.entries(value).forEach(([key, number]) => node.style.setProperty(`--${key}`, number));
    else if (name === 'class') node.className = value;
    else if (name in node && !name.includes('-')) node[name] = value;
    else node.setAttribute(name, value === true ? '' : value);
  }
  node.append(...inside.flat(3).filter(part => part !== undefined && part !== null && part !== false));
  return node;
}

export function fill(node, ...inside) {
  node.replaceChildren(...inside.flat(3).filter(part => part !== undefined && part !== null && part !== false));
  node.removeAttribute('aria-busy');
  return node;
}

export function say(text, { bad = false, action } = {}) {
  const note = make('div', { class: `message${bad ? ' bad' : ''}` }, make('span', {}, text), action);
  find('messages').append(note);
  setTimeout(() => note.remove(), action || bad ? 12000 : 4500);
}

/** Run something for a button: no second click meanwhile, and errors in plain words. */
export async function busy(button, work, wrong = null) {
  if (button) button.disabled = true;
  if (wrong) wrong.textContent = '';
  try {
    return await work();
  } catch (error) {
    if (!(error instanceof Refused)) console.error(error);
    if (wrong) wrong.textContent = error.message;
    else say(error.message, { bad: true });
  } finally {
    if (button) button.disabled = false;
  }
}

export function onSubmit(form, work) {
  form.addEventListener('submit', event => {
    event.preventDefault();
    busy(form.querySelector('button:not([type="button"])'), () => work(Object.fromEntries(new FormData(form)), form), form.querySelector('.wrong') ?? form.parentElement.querySelector('.wrong'));
  });
}

/** Show a window above the page and give the focus back when it closes. */
export function openWindow(node) {
  const before = document.activeElement;
  const shade = node.classList.contains('modal-backdrop') ? node : make('div', { class: 'modal-backdrop' }, node);
  const keep = shade === node;
  const close = () => {
    removeEventListener('keydown', keys, true);
    keep ? shade.hidden = true : shade.remove();
    before?.focus();
  };
  const keys = event => {
    if (event.key === 'Escape') return close();
    if (event.key !== 'Tab') return;
    const stops = [...shade.querySelectorAll('button, input, select, textarea, a[href]')].filter(stop => !stop.disabled && stop.offsetParent);
    const edge = event.shiftKey ? stops[0] : stops.at(-1);
    if (document.activeElement === edge || !shade.contains(document.activeElement)) {
      event.preventDefault();
      (event.shiftKey ? stops.at(-1) : stops[0])?.focus();
    }
  };
  shade.onmousedown = event => event.target === shade && close();
  shade.querySelectorAll('[data-close]').forEach(button => { button.onclick = close; });
  addEventListener('keydown', keys, true);
  keep ? shade.hidden = false : document.body.append(shade);
  shade.querySelector('input:not([type="hidden"]), textarea, button')?.focus();
  return close;
}

export const count = (number, one, many = `${one}s`) => `${number.toLocaleString('en')} ${number === 1 ? one : many}`;
export const clock = time => (time ?? '').replace(/T(\d\d:\d\d:\d\d).*/, ' $1');
export const marker = number => (number ? make('span', { class: 'marker', role: 'img', 'aria-label': `Exhibit ${number}` }, String(number)) : null);

export function bytes(size) {
  for (const unit of ['bytes', 'KB', 'MB']) {
    if (size < 1000) return `${unit === 'bytes' || size >= 100 ? Math.round(size) : size.toFixed(1)} ${unit}`;
    size /= 1000;
  }
  return `${size.toFixed(1)} GB`;
}

export function level(name) {
  const strength = 4 - LEVELS.indexOf(name);
  return make('span', { class: 'level', title: name, role: 'img', 'aria-label': name, data: { worst: name } },
    [1, 2, 3, 4].map(step => make('i', { class: step <= strength ? 'on' : '', vars: { step } })));
}

export const levelsInWords = levels => LEVELS.filter(name => levels[name]).map((name, place, all) => [make('span', { class: 'worst', data: { worst: name } }, `${levels[name]} ${name}`), place < all.length - 1 && ', ']);

export async function copy(text) {
  await navigator.clipboard.writeText(text);
  say('Copied');
}

/** Save a file. In the browser version downloads have to pass through the page. */
export async function save(path, name) {
  let address = base + path;
  if (base) {
    const reply = await fetch(address);
    if (!reply.ok) throw new Refused(`The server answered with error ${reply.status}`, reply.status);
    address = URL.createObjectURL(await reply.blob());
    setTimeout(() => URL.revokeObjectURL(address), 60000);
  }
  make('a', { href: address, download: name ?? '' }).click();
}

const light = find('theme');
const nameLight = () => { if (light) light.textContent = page.dataset.light === 'off' ? 'Turn the light on' : 'Turn the light off'; };
light?.addEventListener('click', () => {
  page.dataset.light = page.dataset.light === 'off' ? 'on' : 'off';
  localStorage.setItem('eviforge_light', page.dataset.light);
  nameLight();
});
nameLight();
find('signOut')?.addEventListener('click', async () => {
  await api('/auth/logout', { method: 'POST' }).catch(() => {});
  go('/web/login');
});
