const page = document.documentElement;
export const base = page.dataset.root.slice(0, -'/web'.length);
export const editor = ['admin', 'analyst'].includes(page.dataset.role);
export const mayEdit = editor && !('closed' in page.dataset);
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

const pause = time => new Promise(done => { setTimeout(done, time); });
const answers = () => fetch(`${base}/api/health`, { cache: 'no-store' }).then(({ ok }) => ok, () => false);
let absence = null, signingIn = null;

/** The server is gone. Say so, and go on when it answers again. */
export function untilItAnswers() {
  absence ??= (async () => {
    let note = null;
    await pause(300);
    while (!await answers()) {
      note ??= say('EviForge does not answer. This page keeps trying and goes on by itself as soon as it can.', { bad: true });
      await pause(2000);
    }
    note?.remove();
    absence = null;
  })();
  return absence;
}

/** A sign-in lasts for an hour. Asking for the password on top of the page keeps everything that somebody typed. */
export function signInAgain() {
  signingIn ??= new Promise(done => {
    let known = false;
    formWindow({
      title: 'Sign in again', action: 'Sign in', cancel: 'Leave this page',
      inside: [make('p', {}, 'Your sign-in has run out. Nothing on this page is lost.'),
        make('label', {}, 'Name', make('input', { name: 'username', value: page.dataset.user, readOnly: true, autocomplete: 'username' })),
        make('label', {}, 'Password', make('input', { name: 'password', type: 'password', required: true, autocomplete: 'current-password', autofocus: true }))],
      save: async values => { await api('/auth/token', { method: 'POST', body: new URLSearchParams(values) }); known = true; },
      left: () => (known ? done() : go('/web/login', true)),
    });
  }).finally(() => { signingIn = null; });
  return signingIn;
}

export async function api(path, { method = 'GET', json, body } = {}) {
  // Another site can make a browser send a form to this server, but not together with a header of its own.
  const headers = method === 'GET' ? {} : { 'X-EviForge': '1' };
  if (json !== undefined) headers['content-type'] = 'application/json';
  let reply;
  for (let tries = 0; ; tries += 1) {
    reply = await fetch(`${base}/api${path}`, { method, headers, body: json === undefined ? body : JSON.stringify(json) }).catch(() => null);
    if (reply?.status === 401 && page.dataset.user && !['/auth/token', '/auth/logout'].includes(path)) await signInAgain();
    else if (reply && ![502, 503, 504].includes(reply.status)) break;
    else if (method === 'GET' && tries < 5) await untilItAnswers();
    else {
      untilItAnswers();
      throw new Refused('EviForge did not answer. When it is back, look whether this was saved, and try again if not.', 0);
    }
  }
  if (reply.status === 428) go('/web/ack', true);
  const told = await reply.json().catch(() => null);
  if (!reply.ok) throw new Refused(inWords(told?.detail) ?? `The server answered with error ${reply.status}`, reply.status);
  return told;
}

/** Open another page of EviForge, and come back here afterwards if asked to. */
export function go(path, back = false) {
  const here = location.pathname.slice(base.length) + location.search + location.hash;
  location.assign((path.startsWith(base) ? '' : base) + path + (back ? `?next=${encodeURIComponent(here)}` : ''));
}

const real = inside => inside.flat(4).filter(part => part !== undefined && part !== null && part !== false && part !== '');

/** Build an element. Texts are always texts, so a file name can never become part of the page. */
export function make(tag, about = {}, ...inside) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(about)) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith('on')) node.addEventListener(name.slice(2), value);
    else if (name === 'data') Object.assign(node.dataset, value);
    else if (name === 'vars') Object.entries(value).forEach(([key, number]) => node.style.setProperty(`--${key}`, number));
    else if (name === 'class') node.className = value;
    else if (name in node && name !== 'list' && !name.includes('-')) node[name] = value; // the property `list` can only be read
    else node.setAttribute(name, value === true ? '' : value);
  }
  node.append(...real(inside));
  return node;
}

/** After a part of the page was drawn anew, the same button is another element. `data-key` or the id says which one took its place. */
const successor = (node, inside = document) => (node?.dataset.key ? inside.querySelector(`[data-key="${CSS.escape(node.dataset.key)}"]`) : node?.id ? find(node.id) : null);

export function fill(node, ...inside) {
  const focused = node.contains(document.activeElement) && document.activeElement !== node ? document.activeElement : null;
  node.replaceChildren(...real(inside));
  node.removeAttribute('aria-busy');
  if (focused && !focused.isConnected) (successor(focused, node) ?? node.closest('[tabindex="-1"]'))?.focus({ preventScroll: true });
  return node;
}

/** The button that brought something here may be gone now, so the keyboard goes on at the new part. */
export function readOn(node) {
  node.tabIndex = -1;
  node.focus({ preventScroll: true });
}

/** Good news leaves by itself, bad news stays until somebody closes it. */
export function say(text, { bad = false, action } = {}) {
  const place = find('messages').querySelector(bad ? '[role="alert"]' : '[role="status"]');
  const note = make('div', { class: `message${bad ? ' bad' : ''}` }, make('span', {}, text),
    make('div', { class: 'buttons' }, action, make('button', { type: 'button', onclick: () => note.remove() }, 'Close')));
  for (const old of [...place.children]) if (!bad || old.firstChild.textContent === text) old.remove();
  place.append(note);
  if (bad) return note;
  let timer;
  const leave = () => { timer = setTimeout(() => note.remove(), action ? 12000 : 6000); };
  const stay = () => clearTimeout(timer);
  for (const [event, work] of [['pointerenter', stay], ['focusin', stay], ['pointerleave', leave], ['focusout', leave]]) note.addEventListener(event, work);
  leave();
  return note;
}

/** Run something for a button: no second click meanwhile, and errors in plain words. */
export async function busy(button, work, wrong = null) {
  if (button?.getAttribute('aria-disabled') === 'true') return;
  button?.setAttribute('aria-disabled', 'true');
  if (wrong) wrong.textContent = '';
  try {
    return await work();
  } catch (error) {
    if (!(error instanceof Refused)) console.error(error);
    if (wrong) wrong.textContent = error.message;
    else say(error.message, { bad: true });
  } finally {
    button?.removeAttribute('aria-disabled');
  }
}

const values = form => Object.fromEntries(new FormData(form));

export function onSubmit(form, work) {
  form.addEventListener('submit', event => {
    event.preventDefault();
    busy(form.querySelector('button:not([type="button"])'), () => work(values(form), form), form.querySelector('.wrong') ?? form.parentElement.querySelector('.wrong'));
  });
  if ('early' in form.dataset) form.requestSubmit();
}

let windows = 0;

/** Show a window above the page. When it closes, the focus goes back to where it was. */
export function openWindow(title, inside, { left, unsaved = () => false, warn } = {}) {
  const before = document.activeElement, around = [];
  for (let place = before; place; place = place.parentElement) around.push(place);
  const name = `window-${windows += 1}`;
  const node = make('dialog', { class: 'sheet', 'aria-labelledby': name }, make('h2', { id: name }, title), inside);
  node.opener = before;
  let warned = false;
  const leave = event => {
    if (!unsaved() || warned) return node.close();
    event.preventDefault();
    warned = true;
    warn();
  };
  node.addEventListener('cancel', event => event.target === node && leave(event));
  node.addEventListener('mousedown', event => {
    const edge = node.getBoundingClientRect();
    if (event.target === node && (event.clientX < edge.left || event.clientX > edge.right || event.clientY < edge.top || event.clientY > edge.bottom)) leave(event);
  });
  node.addEventListener('close', () => {
    node.remove();
    // Many lines have a button with the same key, so look close to the old one first.
    if ([null, document.body].includes(document.activeElement)) (before?.isConnected ? before : around.filter(({ isConnected }) => isConnected).map(place => successor(before, place)).find(Boolean))?.focus({ preventScroll: true });
    left?.();
  });
  node.querySelectorAll('[data-close]').forEach(button => { button.onclick = () => node.close(); });
  document.body.append(node);
  node.showModal();
  return () => node.close();
}

/** A window with a form in it. It closes once `save` has worked, and warns before it throws away what somebody typed. */
export function formWindow({ title, inside, action, cancel = 'Cancel', danger = false, more, save, left }) {
  const wrong = make('p', { class: 'wrong', role: 'alert' });
  const form = make('form', {}, inside, wrong,
    make('div', { class: 'buttons' }, make('button', { class: danger ? 'danger' : 'main' }, action), more, make('button', { type: 'button', class: 'quiet', data: { close: '' } }, cancel)));
  const state = () => JSON.stringify(values(form));
  const first = state();
  const close = openWindow(title, form, { left, unsaved: () => state() !== first, warn: () => { wrong.textContent = 'This is not saved yet. Press Escape once more to throw it away.'; } });
  onSubmit(form, async typed => { await save(typed); close(); });
  return close;
}

export const count = (number, one, many = `${one}s`) => `${number.toLocaleString('en')} ${number === 1 ? one : many}`;
export const clock = time => (time ?? '').replace(/T(\d\d:\d\d:\d\d).*/, ' $1');
export const named = text => make('bdi', {}, text);
export const capital = text => text.charAt(0).toUpperCase() + text.slice(1);

/** Long names lose their middle, because the ending says what kind of file it is. Chinese and Japanese signs are twice as wide. */
export function short(name, most) {
  const signs = [...new Intl.Segmenter('en').segment(name)].map(({ segment }) => segment);
  const width = sign => (sign.codePointAt(0) > 0x2e7f ? 2 : 1);
  if (signs.reduce((sum, sign) => sum + width(sign), 0) <= most) return name;
  const first = (from, room) => from.slice(0, from.findIndex(sign => (room -= width(sign)) < 0));
  return `${first(signs, Math.ceil(most * .6) - 1).join('').trimEnd()}…${first(signs.toReversed(), Math.floor(most * .4)).reverse().join('').trimStart()}`;
}

/** The small yellow marker. When it does something, the keyboard still skips it: the large markers do the same. */
export function marker(number, onclick) {
  if (!number) return null;
  return onclick ? make('button', { type: 'button', class: 'marker', tabIndex: -1, title: `Look at exhibit ${number}`, 'aria-label': `Exhibit ${number}`, onclick: () => onclick(number) }, String(number))
    : make('span', { class: 'marker', role: 'img', 'aria-label': `Exhibit ${number}` }, String(number));
}
export const markers = (numbers, onclick) => make('span', { class: 'markers' }, numbers.map(number => marker(number, onclick)));

export function bytes(size) {
  if (size < 1000) return count(size, 'byte');
  const step = [1e3, 1e6, 1e9].findLast(step => size >= step * .9995);
  return `${(size / step).toLocaleString('en', { maximumFractionDigits: size / step < 99.95 ? 1 : 0 })} ${{ 1e3: 'KB', 1e6: 'MB', 1e9: 'GB' }[step]}`;
}

export function level(name) {
  const strength = 4 - LEVELS.indexOf(name);
  return make('span', { class: 'level', title: capital(name), role: 'img', 'aria-label': capital(name), data: { worst: name } },
    [1, 2, 3, 4].map(step => make('i', { class: step <= strength ? 'on' : '', vars: { step } })));
}

export const levelsInWords = levels => LEVELS.filter(name => levels[name]).map((name, place, all) => [make('span', { class: 'worst', data: { worst: name } }, `${levels[name]} ${name}`), place < all.length - 1 && ', ']);

export const nothing = (title, text, ...buttons) => make('div', { class: 'nothing' }, make('h2', {}, title), make('p', {}, text), real(buttons).length > 0 && make('div', { class: 'buttons' }, buttons));

/** What stands in a place whose content could not be fetched. */
export const trouble = (error, again) => nothing('This could not be fetched', error.message, make('button', { type: 'button', onclick: again }, 'Try again'));

export async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    // Browsers keep the clipboard for encrypted pages, and a server in a lab often has none.
    const before = document.activeElement;
    const field = make('textarea', { value: text, class: 'unseen', readOnly: true });
    (document.querySelector('dialog[open]') ?? document.body).append(field);
    field.select();
    const copied = document.execCommand('copy');
    field.remove();
    before?.focus({ preventScroll: true });
    if (!copied) return say('This browser does not let the page copy. Select the text and copy it yourself.', { bad: true });
  }
  say('Copied');
}

/** Save a file. In the browser version downloads have to pass through the page. */
export async function save(path, name) {
  await api('/auth/me');
  let address = base + path;
  if (base) {
    const reply = await fetch(address);
    if (!reply.ok) throw new Refused(`The server answered with error ${reply.status}`, reply.status);
    address = URL.createObjectURL(await reply.blob());
    setTimeout(() => URL.revokeObjectURL(address), 60000);
  }
  make('a', { href: address, download: name ?? '' }).click();
}

/** Single keys get in the way of voice control and typing mistakes, so they can be switched off. */
export const keysAreOn = () => localStorage.getItem('eviforge_keys') !== 'off';
export function bindKeySwitch(box) {
  box.checked = keysAreOn();
  box.onchange = () => localStorage.setItem('eviforge_keys', box.checked ? 'on' : 'off');
}

const light = find('theme');
const nameLight = () => { light.textContent = page.dataset.light === 'off' ? 'Turn the light on' : 'Turn the light off'; };
light.onclick = () => {
  page.dataset.light = page.dataset.light === 'off' ? 'on' : 'off';
  localStorage.setItem('eviforge_light', page.dataset.light);
  nameLight();
};
nameLight();
if (find('signOut')) find('signOut').onclick = async () => {
  await api('/auth/logout', { method: 'POST' }).catch(() => {});
  go('/web/login');
};
