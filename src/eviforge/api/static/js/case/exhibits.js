import { base, busy, bytes, count, fill, find, levelsInWords, make, openWindow, say, LEVELS, mayEdit } from '../base.js';
import { ask, here, id, move } from './here.js';

const row = find('exhibits');
const underway = new Map();
const seen = new Set();
let reload = () => {};

function tent(number, faint = false) {
  const holder = make('div');
  holder.innerHTML = faint
    ? '<svg viewBox="0 0 80 70" aria-hidden="true"><path d="M17 8h40l14 56H3z"/><text x="37" y="50"></text></svg>'
    : '<svg viewBox="0 0 80 70" aria-hidden="true"><path class="ground" d="M2 63h74l3 5H9z"/><path class="side" d="M57 8l7 3 13 52-6 3z"/><path class="face" d="M17 8h40l14 58H3z"/><text x="37" y="50"></text></svg>';
  holder.querySelector('text').textContent = number;
  return holder.firstChild;
}

function exhibit(item) {
  const worst = LEVELS.find(name => item.findings[name]);
  const state = item.running ? `${count(item.running, 'module')} to go` : worst ? levelsInWords({ [worst]: item.findings[worst] }) : item.examined ? 'nothing found' : 'not examined';
  const fresh = seen.size && !seen.has(item.id);
  const button = make('button', {
    type: 'button', class: `exhibit${item.running ? ' working' : ''}${fresh ? ' new' : ''}`, title: `${item.filename}, ${item.kind}`, 'aria-pressed': String(here.exhibit === item.number),
    onclick: () => move({ exhibit: here.exhibit === item.number ? null : item.number }),
  }, tent(item.number), make('span', { class: 'file' }, item.filename), item.running ? make('span', { class: 'progress' }) : make('small', {}, state));
  return make('li', {}, button);
}

const uploading = ([name, share]) => make('li', {}, make('div', { class: 'exhibit new' }, tent('…'), make('span', { class: 'file' }, name), make('span', { class: 'progress', vars: { done: `${Math.round(share * 100)}%` } })));

export function draw() {
  const add = make('li', { data: { edit: '' } }, make('button', { type: 'button', class: 'exhibit add', onclick: addWindow }, tent('+', true), make('span', {}, here.exhibits.length ? 'Add evidence' : 'Drop files here, or choose them')));
  row.classList.toggle('empty', !here.exhibits.length);
  fill(row, here.exhibits.map(exhibit), [...underway].map(uploading), add);
  here.exhibits.forEach(item => seen.add(item.id));
  find('runPipelineBtn').hidden = here.exhibits.every(item => item.examined);
}

function upload(file) {
  const body = new FormData();
  body.append('file', file);
  body.append('modified', file.lastModified);
  return new Promise((done, failed) => {
    const post = new XMLHttpRequest();
    post.open('POST', `${base}/api/cases/${id}/evidence/upload`);
    post.responseType = 'json';
    post.upload.onprogress = ({ loaded, total }) => { underway.set(file.name, loaded / total); draw(); };
    post.onload = () => (post.status === 200 ? done(post.response) : failed(new Error(`${file.name}: ${post.response?.detail ?? `error ${post.status}`}`)));
    post.onerror = () => failed(new Error(`${file.name} did not arrive. A folder cannot be added, only files.`));
    post.send(body);
  });
}

async function take(name, bring) {
  underway.set(name, 0);
  draw();
  try {
    const { id: fresh } = await bring();
    await ask(`/evidence/${fresh}/examine`, { method: 'POST' });
  } catch (error) {
    say(error.message, { bad: true });
  }
  underway.delete(name);
  await reload();
}

async function takeAll(files) {
  for (const file of files) await take(file.name, () => upload(file));
}

async function addWindow() {
  const pick = make('input', { type: 'file', multiple: true });
  const waiting = make('div', {}, make('p', { class: 'soft' }, 'Looking into the import folder'));
  const close = openWindow(make('div', { class: 'sheet dialog', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Add evidence' },
    make('h2', {}, 'Add evidence'),
    make('label', {}, 'Files from this computer', pick, make('small', {}, 'You can also drop them anywhere on the page. EviForge works on a copy and never touches the original.')),
    waiting,
    make('div', { class: 'buttons' }, make('button', { type: 'button', class: 'quiet', 'data-close': true }, 'Close'))));
  pick.onchange = () => { close(); takeAll([...pick.files]); };
  await busy(null, async () => {
    const { root, files } = await ask('/import-files');
    fill(waiting, make('h3', {}, 'From the import folder'),
      files.length ? make('ul', { class: 'plain' }, files.map(({ name, size }) => make('li', {}, make('span', {}, name, make('small', {}, bytes(size))),
        make('button', { type: 'button', onclick: () => { close(); take(name, () => ask('/evidence', { method: 'POST', json: { filename: name } })); } }, 'Add'))))
        : make('p', { class: 'soft' }, `Large images are quicker this way: put them into ${root} and they show up here.`));
  });
}

export function listen(refresh) {
  reload = refresh;
  if (!mayEdit) return;
  const cover = find('dropping');
  let depth = 0;
  const files = event => event.dataTransfer?.types.includes('Files');
  addEventListener('dragenter', event => { if (files(event)) { depth += 1; cover.hidden = false; } });
  addEventListener('dragleave', event => { if (files(event) && (depth -= 1) <= 0) { depth = 0; cover.hidden = true; } });
  addEventListener('dragover', event => { if (files(event)) event.preventDefault(); });
  addEventListener('drop', event => {
    if (!files(event)) return;
    event.preventDefault();
    depth = 0;
    cover.hidden = true;
    takeAll([...event.dataTransfer.files]);
  });
}
