import { base, busy, bytes, capital, clock, fill, find, make, marker, mayEdit, named, nothing, readOn, save, say, short } from '../base.js';
import { address, ask, here, id, look } from './here.js';

const PICTURES = /\.(png|jpe?g|gif|webp|bmp)$/i;
const SIDE = ['module', 'evidence_id', 'file', 'picture', 'summary', 'findings', 'events'];
const STEP = 100;

const encoded = path => path.split('/').map(encodeURIComponent).join('/');
const stored = path => `/api/artifacts/${id}/${encoded(path)}`;
const inWords = key => capital(key.replaceAll('_', ' '));
const simple = value => value === null || typeof value !== 'object';

function text(value) {
  if (typeof value === 'boolean') return value ? 'yes' : 'no';
  if (typeof value === 'number') return value.toLocaleString('en', { maximumFractionDigits: 3 });
  if (Array.isArray(value)) return value.every(simple) ? value.map(text).join(', ') : JSON.stringify(value);
  if (value && typeof value === 'object') return Object.entries(value).map(([key, part]) => `${key}: ${simple(part) ? text(part) : JSON.stringify(part)}`).join(', ');
  return /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d/.test(value ?? '') ? clock(value) : String(value ?? '');
}

/** A table that grows by a hundred lines when somebody wants to see more. */
function table(name, head, rows) {
  const body = make('tbody');
  const more = make('button', { type: 'button', class: 'small', onclick: () => { const first = body.rows.length; grow(); readOn(body.rows[first]); } });
  const grow = () => {
    body.append(...rows.slice(body.rows.length, body.rows.length + STEP).map(row => make('tr', {}, row.map(cell => make('td', {}, short(cell, 400))))));
    const rest = rows.length - body.rows.length;
    more.hidden = rest < 1;
    more.textContent = `Show ${Math.min(STEP, rest)} more of ${rest.toLocaleString('en')}`;
  };
  grow();
  return [make('div', { class: 'wide', tabIndex: 0, role: 'group', 'aria-label': name }, make('table', {}, make('thead', {}, make('tr', {}, head.map(title => make('th', {}, title)))), body)), more];
}

function rowsOf(name, items) {
  const keys = [...new Set(items.slice(0, 200).flatMap(Object.keys))].filter(key => items.some(item => ![undefined, null, '', false].includes(item[key]) && text(item[key]) !== '')).slice(0, 9);
  return table(name, keys.map(inWords), items.map(item => keys.map(key => text(item[key]))));
}

/** How random the bytes are, from the start of the file to its end. Full height is pure noise: packed or encrypted. */
const noise = values => make('figure', {}, make('div', { class: 'noise', 'aria-hidden': 'true' }, values.map(value => make('i', { vars: { share: value / 8 } }))), make('small', {}, 'How random the bytes are, from the start of the file to its end. Full height means packed or encrypted.'));

/** A result the way a person reads it: facts first, then lists as tables. */
function readable(data, depth = 0) {
  if (Array.isArray(data)) return data.every(simple) ? make('ul', {}, data.slice(0, 500).map(item => make('li', {}, text(item)))) : rowsOf('Lines', data.map(item => (simple(item) || Array.isArray(item) ? { value: item } : item)));
  const parts = Object.entries(data ?? {}).filter(([key]) => depth || !SIDE.includes(key));
  const facts = parts.filter(([, value]) => simple(value) && value !== null && value !== '');
  const long = facts.filter(([, value]) => typeof value === 'string' && (value.length > 300 || value.includes('\n')));
  const lists = parts.filter(([, value]) => !simple(value));
  const none = lists.filter(([, value]) => !Object.keys(value).length).map(([key]) => inWords(key));
  const title = key => make(depth ? 'h4' : 'h3', {}, inWords(key));
  return [
    !depth && data.summary && make('p', {}, data.summary),
    facts.length > long.length && make('dl', { class: 'facts' }, facts.filter(fact => !long.includes(fact)).map(([key, value]) => [make('dt', {}, inWords(key)), make('dd', {}, text(value))])),
    long.map(([key, value]) => [title(key), make('pre', { tabIndex: 0 }, value)]),
    lists.filter(([, value]) => Object.keys(value).length).map(([key, value]) => [title(key),
      key === 'entropy_map' ? noise(value) : Array.isArray(value) ? (value.every(simple) ? make('ul', {}, value.slice(0, 500).map(item => make('li', {}, text(item)))) : rowsOf(inWords(key), value)) : depth < 3 ? make('div', { class: 'nested' }, readable(value, depth + 1)) : make('p', {}, text(value))]),
    none.length > 0 && make('p', { class: 'soft' }, `Nothing under: ${none.join(', ')}`),
    !depth && (data.findings?.length > 0 || data.events?.length > 0) && make('p', { class: 'soft' }, 'The findings and events of this result stand under Findings and Timeline.')];
}

async function firstBytes(path, most) {
  const reader = (await fetch(base + stored(path))).body.getReader();
  const got = [];
  while (got.length < most) {
    const { done, value } = await reader.read();
    if (done) break;
    got.push(...value.subarray(0, most - got.length));
  }
  reader.cancel();
  return got;
}

async function hex(path, wide) {
  const all = await firstBytes(path, 512), lines = [];
  for (let at = 0; at < all.length; at += wide) {
    const part = all.slice(at, at + wide);
    lines.push(`${at.toString(16).padStart(4, '0')}  ${part.map(byte => byte.toString(16).padStart(2, '0')).join(' ').padEnd(wide * 3)} ${part.map(byte => (byte > 31 && byte < 127 ? String.fromCharCode(byte) : '.')).join('')}`);
  }
  return [make('p', { class: 'soft' }, all.length < 512 ? 'All bytes of this file' : 'The first 512 bytes'), make('pre', { class: 'hex', tabIndex: 0 }, lines.join('\n'))];
}

async function picture(path) {
  const data = await (await fetch(base + stored(path))).blob();
  const source = URL.createObjectURL(new Blob([data], { type: 'image/*' }));
  const image = make('img', { src: source, alt: 'The picture in this file' });
  await image.decode().catch(() => {});
  return image.naturalWidth ? image : make('p', { class: 'soft' }, 'This picture is damaged, so the browser cannot show it.');
}

/** An exhibit that was made from this very file. */
const twin = file => here.exhibits.find(item => item.filename === file.name && item.size === file.size && item.origin === `exhibit ${file.number}, ${file.module}`);

function promote(file, changed) {
  const known = twin(file);
  if (known) return make('span', {}, 'This is ', marker(known.number, look), ' already');
  return mayEdit && make('button', { type: 'button', onclick: ({ currentTarget }) => busy(currentTarget, async () => {
    const fresh = await ask('/evidence/from-artifact', { method: 'POST', json: { path: file.path } });
    await ask(`/evidence/${fresh.id}/examine`, { method: 'POST' });
    await changed();
    const { number } = here.exhibits.find(item => item.id === fresh.id);
    say(`${fresh.name} is exhibit ${number} now`, { action: make('button', { type: 'button', onclick: () => look(number) }, 'Look at it') });
  }) }, 'Make it an exhibit');
}

async function preview(file, changed) {
  const about = await ask(`/artifacts/file?path=${encodeURIComponent(file.path)}`);
  const raw = { json: () => JSON.stringify(about.data, null, 2), jsonl: () => about.data.map(line => JSON.stringify(line)).join('\n') }[about.kind];
  const shown = {
    json: () => readable(about.data),
    jsonl: () => readable(about.data),
    csv: () => (about.rows.length ? table(file.name, about.rows[0], about.rows.slice(1)) : make('p', { class: 'soft' }, 'This table is empty.')),
    text: () => (about.text.trim() ? make('pre', { tabIndex: 0 }, about.text) : make('p', { class: 'soft' }, 'This file is empty.')),
    binary: () => hex(file.path, find('panel').clientWidth < 620 ? 8 : 16),
    too_large: () => make('p', { class: 'soft' }, 'This file is too large to show here. Save it to look at it.'),
  };
  const body = make('div', { class: 'preview' }, PICTURES.test(file.name) ? await picture(file.path) : await shown[about.kind]());
  let plain = false;
  const turn = make('button', { type: 'button', class: 'small', onclick: async () => {
    plain = !plain;
    turn.textContent = plain ? 'Show it as a table' : 'Show the raw data';
    fill(body, plain ? make('pre', { tabIndex: 0 }, raw()) : await shown[about.kind]());
  } }, 'Show the raw data');
  return [make('h2', {}, named(file.kind === 'result' && file.number ? `${file.module}, exhibit ${file.number}` : file.name)),
    make('p', { class: 'soft' }, file.kind === 'recovered' ? `Recovered by ${file.module} from exhibit ${file.number}, ${bytes(file.size)}` : bytes(file.size)),
    make('div', { class: 'buttons' }, make('button', { type: 'button', class: file.kind === 'recovered' ? null : 'small', onclick: ({ currentTarget }) => busy(currentTarget, () => save(stored(file.path), file.name)) }, 'Save'), file.kind === 'recovered' && promote(file, changed), raw && turn),
    body, about.truncated && make('p', { class: 'soft' }, 'Only the beginning is shown. Save the file to see all of it.')];
}

export async function show(stage, changed) {
  const files = (await ask('/files')).filter(({ number }) => !here.exhibit || number === here.exhibit);
  if (!files.length) return fill(stage, nothing('No files yet', 'Results, recovered files and reports are kept here.'));
  const view = make('div', { class: 'preview', tabIndex: -1 }, nothing('Choose a file', 'Its content shows up here.'));
  const told = make('p', { class: 'unseen', role: 'status' });
  const buttons = new Map();
  const list = make('nav', { 'aria-label': 'Files' });
  const open = async (file, follow) => {
    history.replaceState(null, '', address({ file: file.path }));
    here.file = file.path;
    buttons.forEach((button, path) => (path === file.path ? button.setAttribute('aria-current', 'true') : button.removeAttribute('aria-current')));
    const inside = await preview(file, changed);
    if (here.file !== file.path) return;
    const back = make('button', { type: 'button', class: 'small back', onclick: () => { buttons.get(file.path)?.focus({ preventScroll: true }); list.scrollIntoView({ block: 'start' }); } }, 'Back to the list');
    fill(view, back, inside);
    told.textContent = `${file.name} is open`;
    if (follow && back.offsetParent) {
      view.focus({ preventScroll: true });
      view.scrollIntoView({ block: 'start' });
    }
  };
  const entry = file => {
    const single = file.kind === 'result' && file.number;
    const button = make('button', { type: 'button', data: { key: file.path }, onclick: () => busy(null, () => open(file, true)) },
      make('span', {}, file.kind === 'recovered' && !here.exhibit && [marker(file.number), ' '], single ? file.module : named(short(file.name, 44))), make('small', {}, bytes(file.size)));
    buttons.set(file.path, button);
    return make('li', {}, button);
  };
  const report = file => make('li', {}, make('a', { href: base + stored(file.path), target: '_blank' }, make('span', {}, named(file.name)), make('small', {}, bytes(file.size))));
  const part = (title, ...inside) => make('section', {}, make('h2', {}, title), inside);
  const of = kind => files.filter(file => file.kind === kind);
  const recovered = of('recovered').sort((a, b) => a.number - b.number || a.name.localeCompare(b.name, 'en', { numeric: true }));
  const results = here.exhibits.map(item => [item, of('result').filter(({ number }) => number === item.number)]).filter(([, found]) => found.length);
  const others = of('result').filter(({ number }) => !number);
  fill(list,
    recovered.length > 0 && part('Recovered files', make('ul', {}, recovered.map(entry))),
    results.length > 0 && part('Results', results.map(([item, found]) => (here.exhibit ? make('ul', {}, found.map(entry)) : make('details', { open: results.length < 4 || found.some(({ path }) => path === here.file) }, make('summary', {}, marker(item.number), named(short(item.filename, 24))), make('ul', {}, found.map(entry)))))),
    others.length > 0 && part('The whole case', make('ul', {}, others.map(entry))),
    of('report').length > 0 && part('Reports', make('ul', {}, of('report').reverse().map(report))));
  fill(stage, told, make('div', { class: 'files' }, list, view));
  const wanted = files.find(({ path }) => path === here.file && !path.startsWith('reports/'));
  if (wanted) await open(wanted, false);
}

