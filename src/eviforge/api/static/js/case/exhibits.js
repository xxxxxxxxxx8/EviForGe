import { base, busy, bytes, count, fill, find, levelsInWords, make, mayEdit, named, openWindow, say, short, signInAgain, untilItAnswers, LEVELS } from '../base.js';
import { ask, here, id, move } from './here.js';

const SHELF = 8;
const row = find('exhibits');
const under = find('underExhibits');
const tiles = new Map();
const underway = new Set();
const most = new Map();
const shelf = make('div', { role: 'toolbar', 'aria-label': 'Exhibits' });
const extra = make('div');
let refresh = () => {}, first = true, all = false;

export function tent(number) {
  const drawn = find('tent').content.querySelector('svg').cloneNode(true);
  drawn.querySelector('text').textContent = number;
  return drawn;
}

/** A name on one line loses its middle when there is no room. The last letters and the ending always stay. */
function inOneLine(name) {
  const [, first, last] = /^(.{8,}?)((?!\p{M})[^.\u0590-\u08ff]{0,4}\.\w{1,8})$/u.exec(name) ?? [null, name, null];
  return make('bdi', {}, make('span', {}, first), last);
}

const state = item => {
  const worst = LEVELS.find(name => item.findings[name]);
  if (worst) return levelsInWords({ [worst]: item.findings[worst] });
  return here.unfinished.has(item.id) ? make('span', { class: 'worst', data: { worst: 'high' } }, 'Not finished') : item.examined ? 'Nothing found' : 'Not examined';
};

function tile(item) {
  const button = make('button', { type: 'button', class: `exhibit${first ? '' : ' new'}`, data: { number: item.number }, onclick: () => move({ exhibit: here.exhibit === item.number ? null : item.number, q: '' }) },
    tent(item.number), make('span', { class: 'file' }), make('small'));
  button.title = `${item.filename}, ${item.kind}`;
  return button;
}

function update(button, item) {
  most.set(item.id, Math.max(item.running, most.get(item.id) ?? 0));
  if (!item.running) most.delete(item.id);
  const told = item.running ? `${count(item.running, 'module')} to go` : state(item);
  const small = fill(button.querySelector('small'), told);
  fill(button.querySelector('.file'), here.exhibits.length > SHELF ? inOneLine(item.filename) : named(short(item.filename, 32)));
  button.querySelector('.progress')?.remove();
  if (item.running) small.before(make('span', { class: 'progress', vars: { done: `${100 - Math.round(100 * item.running / (most.get(item.id) + 1))}%` } }));
  button.setAttribute('aria-pressed', String(here.exhibit === item.number));
  button.setAttribute('aria-label', `Exhibit ${item.number}, ${item.filename}, ${small.textContent}`);
}

const arriving = file => make('div', { class: 'exhibit waiting' }, tent(''), make('span', { class: 'file' }, named(short(file.name, 32))), make('span', { class: 'progress', vars: { done: `${Math.round(file.share * 100)}%` } }), make('small', {}, file.share ? 'Arriving' : 'Waiting'));

const add = make('button', { type: 'button', class: 'exhibit add', onclick: addWindow }, tent('+'), make('span', { class: 'file' }));
const unfold = make('button', { type: 'button', class: 'small', 'aria-expanded': 'false', onclick: () => { all = !all; fold(); } });

/** More than four rows of exhibits would push the case off the screen. */
function fold() {
  row.classList.toggle('all', all);
  const hidden = row.classList.contains('many') && (all || row.scrollHeight > row.clientHeight + 4);
  under.hidden = !row.classList.contains('many');
  unfold.style.visibility = hidden ? 'visible' : 'hidden';
  unfold.textContent = all ? 'Show fewer' : `Show all ${here.exhibits.length} exhibits`;
  unfold.setAttribute('aria-expanded', String(all));
}

function reveal(button) {
  if (all || !button || button.offsetTop + button.offsetHeight <= row.clientHeight + row.offsetTop) return;
  all = true;
  fold();
}

export function draw() {
  const number = here.exhibits.length;
  row.classList.toggle('empty', !number && !underway.size);
  row.classList.toggle('many', number > SHELF);
  here.exhibits.forEach(item => {
    if (!tiles.has(item.id)) tiles.set(item.id, tile(item));
    update(tiles.get(item.id), item);
  });
  const shown = here.exhibits.map(item => tiles.get(item.id));
  if (shown.some((button, place) => shelf.children[place] !== button) || shelf.children.length !== number) shelf.replaceChildren(...shown);
  const stop = shown.find(button => button === document.activeElement) ?? shown.find(button => button.getAttribute('aria-pressed') === 'true') ?? shown.find(button => button.tabIndex === 0) ?? shown[0];
  shown.forEach(button => { button.tabIndex = button === stop ? 0 : -1; });
  add.lastChild.textContent = number || underway.size ? 'Add evidence' : 'Drop files here, or choose them';
  if (!row.contains(shelf)) row.replaceChildren(shelf, extra);
  extra.replaceChildren(...[...underway].map(arriving), ...(mayEdit ? [add] : []));
  if (!number && !mayEdit) extra.replaceChildren(make('p', { class: 'nothing' }, 'There is no evidence in this case yet.'));
  row.removeAttribute('aria-busy');
  fold();
  reveal(shown.find(button => button.getAttribute('aria-pressed') === 'true'));
  first = false;
  const fresh = here.exhibits.filter(({ examined }) => !examined).length;
  find('runPipelineBtn').hidden = !fresh;
  find('runPipelineBtn').textContent = fresh === number ? 'Examine everything' : `Examine ${count(fresh, 'new exhibit')}`;
}

shelf.addEventListener('keydown', event => {
  const stops = [...shelf.children], place = stops.indexOf(event.target);
  const next = { ArrowRight: place + 1, ArrowDown: place + 1, ArrowLeft: place - 1, ArrowUp: place - 1, Home: 0, End: stops.length - 1 }[event.key];
  if (next === undefined || place < 0) return;
  event.preventDefault();
  stops.at(next % stops.length).focus();
});
shelf.addEventListener('focusin', ({ target }) => {
  [...shelf.children].forEach(button => { button.tabIndex = button === target ? 0 : -1; });
  reveal(target);
});

function send(file) {
  const body = new FormData();
  body.append('file', file.file);
  body.append('modified', file.file.lastModified);
  return new Promise((done, failed) => {
    const post = new XMLHttpRequest();
    post.open('POST', `${base}/api/cases/${id}/evidence/upload`);
    post.setRequestHeader('X-EviForge', '1');
    post.responseType = 'json';
    post.upload.onprogress = ({ loaded, total }) => { file.share = loaded / total; draw(); };
    post.onload = () => (post.status === 200 ? done(post.response) : failed(Object.assign(new Error(post.response?.detail ?? `the server answered with error ${post.status}`), { status: post.status })));
    post.onerror = () => { untilItAnswers(); failed(new Error('it did not arrive. Add it again when EviForge answers')); };
    post.send(body);
  });
}

async function upload(file) {
  try {
    return await send(file);
  } catch (error) {
    if (error.status !== 401) throw error;
    await signInAgain();
    return send(file);
  }
}

/** All files stand on the floor at once. They are stored one after the other, so that their numbers follow the order in which they were chosen. */
async function take(files, bring) {
  files.forEach(file => underway.add(file));
  draw();
  for (const file of files) {
    try {
      const fresh = await bring(file);
      await ask(`/evidence/${fresh.id}/examine`, { method: 'POST' });
    } catch (error) {
      say(`${file.name}: ${error.message}`, { bad: true });
    }
    underway.delete(file);
    await refresh();
  }
}

const takeUploads = files => take(files.map(file => ({ name: file.name, share: 0, file })), upload);
const takeImports = names => take(names.map(name => ({ name, share: 0 })), ({ name }) => ask('/evidence', { method: 'POST', json: { filename: name } }));

async function addWindow() {
  const pick = make('input', { type: 'file', multiple: true });
  const folder = make('div', {}, make('p', { class: 'soft' }, 'Looking into the import folder'));
  const close = openWindow('Add evidence', [
    make('label', {}, 'Files from this computer', pick, make('small', {}, 'You can also drop them anywhere on the page. EviForge works on a copy and never touches the original.')),
    folder,
    make('div', { class: 'buttons' }, make('button', { type: 'button', class: 'quiet', data: { close: '' } }, 'Close'))]);
  pick.onchange = () => { const files = [...pick.files]; close(); takeUploads(files); };
  const bring = names => { close(); takeImports(names); };
  await busy(null, async () => {
    const { root, files } = await ask('/import-files');
    fill(folder, make('h3', {}, 'Files in the import folder'),
      files.length ? [make('ul', { class: 'plain', tabIndex: files.length > 5 ? 0 : -1, 'aria-label': 'Files in the import folder' }, files.map(({ name, size }) => make('li', {}, make('span', {}, named(name), make('small', {}, bytes(size))),
        make('button', { type: 'button', class: 'small', 'aria-label': `Add ${name}`, onclick: () => bring([name]) }, 'Add')))),
      files.length > 1 && make('p', {}, make('button', { type: 'button', class: 'small', onclick: () => bring(files.map(({ name }) => name)) }, `Add all ${files.length} files`))]
        : make('p', { class: 'soft' }, 'Large images are quicker this way. Put them into ', make('code', {}, root), ' and they show up here.'));
  });
}

export function listen(changed) {
  refresh = changed;
  new ResizeObserver(fold).observe(row);
  under.append(unfold);
  addEventListener('beforeunload', event => { if (underway.size) event.preventDefault(); });
  if (!mayEdit) return;
  const cover = find('dropping');
  let depth = 0;
  const files = event => event.dataTransfer?.types.includes('Files') && !document.querySelector('dialog[open]');
  addEventListener('dragenter', event => { if (files(event)) { depth += 1; cover.hidden = false; } });
  addEventListener('dragleave', event => { if (files(event) && (depth -= 1) <= 0) { depth = 0; cover.hidden = true; } });
  addEventListener('dragover', event => { if (event.dataTransfer?.types.includes('Files')) event.preventDefault(); });
  addEventListener('drop', event => {
    if (!event.dataTransfer?.types.includes('Files')) return;
    event.preventDefault();
    if (!files(event)) return;
    depth = 0;
    cover.hidden = true;
    const folders = [...event.dataTransfer.items].map(item => item.webkitGetAsEntry?.()).filter(entry => entry?.isDirectory).map(({ name }) => name);
    if (folders.length) say(`${folders.join(', ')}: a folder cannot be added. Open it and drop the files inside, or pack it into a ZIP file.`, { bad: true });
    takeUploads([...event.dataTransfer.files].filter(({ name }) => !folders.includes(name)));
  });
}
