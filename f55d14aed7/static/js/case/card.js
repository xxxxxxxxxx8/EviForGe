import { LEVELS, api, base, busy, bytes, clock, copy, count, fill, find, formWindow, go, isAdmin, levelsInWords, make, marker, mayEdit, named, save, say, trouble } from '../base.js';
import { ask, chosen, failures, here, id, know, move, openFile } from './here.js';

const card = find('card').querySelector('.card');
const [title, content] = card.children;
let changed = () => {}, catalog = null, unfolded = false, picked = null, turn = 0;

/** Beside the panel the card is always open. On a phone it is one line that opens when it is wanted. */
const beside = matchMedia('(min-width: 62rem)');
const unfold = () => { card.open = beside.matches; };
beside.addEventListener('change', unfold);
unfold();

const hash = (name, value) => [make('dt', {}, name), make('dd', {}, make('button', { type: 'button', class: 'hash', title: 'Copy', 'aria-label': `Copy the ${name} hash ${value}`, data: { key: name }, onclick: () => copy(value) }, value))];

function noteWindow(item) {
  formWindow({
    title: `About exhibit ${item.number}`, action: 'Save the note',
    inside: [make('label', {}, 'Note', make('textarea', { name: 'note', rows: 6, maxLength: 20000 }, item.note ?? '')), make('p', { class: 'soft' }, 'Who handed it over, where it was found, what is special about it. It goes into the report.')],
    save: async ({ note }) => { await ask(`/evidence/${item.id}`, { method: 'PATCH', json: { note } }); await changed(); },
  });
}

function result(item) {
  const about = catalog?.find(({ name }) => name === item.module)?.description;
  const name = item.status !== 'FAILED' && item.output_files.length ? make('button', { type: 'button', class: 'link', title: about, data: { key: `result-${item.module}` }, onclick: () => openFile(item.output_files[0]) }, item.module) : make('strong', { title: about }, item.module);
  if (item.status === 'FAILED') return make('li', {}, name, make('span', { class: 'worst', data: { worst: 'high' } }, ' did not finish. '), item.summary, ' ', make('a', { href: `${base}/web/jobs/${item.job_id}` }, `Why ${item.module} failed`));
  return make('li', {}, name, ' ', item.status === 'COMPLETED' ? item.summary : make('span', { class: 'soft' }, item.status === 'RUNNING' ? 'is working' : 'waits for its turn'));
}

const examine = item => ({ currentTarget }) => busy(currentTarget, async () => { await ask(`/evidence/${item.id}/examine`, { method: 'POST' }); await changed(); });

function runOne(item) {
  const pick = make('select', { 'aria-label': 'Module', data: { key: 'module' }, onchange: () => { picked = pick.value; } }, catalog.filter(({ requires_evidence }) => requires_evidence).map(({ name, description }) => make('option', { value: name, selected: name === picked }, `${name}: ${description}`)));
  const run = ({ currentTarget }) => busy(currentTarget, async () => { await ask('/jobs', { method: 'POST', json: { module: pick.value, evidence_id: item.id } }); say(`${pick.value} looks at exhibit ${item.number}`); await changed(); });
  return make('details', { class: 'one', open: unfolded, ontoggle: ({ target }) => { unfolded = target.open; } }, make('summary', { data: { key: 'one' } }, 'Run a single module'), make('div', { class: 'buttons' }, pick, make('button', { type: 'button', class: 'small', data: { key: 'run' }, onclick: run }, 'Run it')));
}

async function exhibit(item) {
  const [about] = await Promise.all([ask(`/evidence/${item.id}`), catalog ?? api('/modules/catalog').then(({ modules }) => { catalog = modules; })]);
  const shown = about.results.filter(({ skipped }) => !skipped);
  const levels = levelsInWords(item.findings);
  return [
    make('section', {}, make('h2', {}, marker(item.number), named(item.filename)),
      make('p', {}, `${item.kind}, ${bytes(item.size)}`), levels.length > 0 && make('p', {}, levels),
      make('p', { class: 'soft' }, `Added ${clock(item.ingested_at)} UTC`), item.origin && make('p', { class: 'soft' }, 'From ', named(item.origin)), item.note && make('p', { class: 'remark', dir: 'auto' }, item.note),
      (mayEdit || isAdmin) && make('div', { class: 'buttons' }, mayEdit && make('button', { type: 'button', class: 'small', data: { key: 'note' }, onclick: () => noteWindow(item) }, item.note ? 'Change the note' : 'Add a note'),
        isAdmin && make('button', { type: 'button', class: 'small', data: { key: 'copy' }, onclick: ({ currentTarget }) => busy(currentTarget, () => save(`/api/cases/${id}/evidence/${item.id}/download`, item.filename)) }, 'Save a copy'))),
    make('section', {}, make('h3', {}, 'Hashes'), make('dl', {}, hash('SHA-256', item.hashes.sha256), hash('MD5', item.hashes.md5))),
    make('section', {}, make('h3', {}, shown.length ? 'Results' : 'Not examined yet'), shown.length > 0 && make('ul', { class: 'results' }, shown.map(result)),
      mayEdit && [make('div', { class: 'buttons' }, make('button', { type: 'button', class: 'small', data: { key: 'again' }, onclick: examine(item) }, shown.length ? 'Examine it again' : 'Examine it')), runOne(item)])];
}

/** Black and white like the time scale: every black part is a finding that somebody has judged. */
function measure(done, all) {
  const parts = Math.min(all, 24);
  return make('div', { class: 'measure', 'aria-hidden': 'true' }, Array.from({ length: parts }, (_, place) => make('i', { class: place < Math.floor(done / all * parts + 1e-9) ? 'done' : '' })));
}

async function wholeCase() {
  const [{ findings, levels }, threads, custody, failed] = await Promise.all([know('/findings'), know('/threads'), know('/custody'), failures()]);
  const judged = findings.filter(({ status }) => status !== 'open').length;
  const number = ({ evidence_id }) => here.exhibits.find(item => item.id === evidence_id)?.number;
  const to = (tab, text) => make('button', { type: 'button', class: 'link', data: { key: `to-${tab}` }, onclick: () => move({ tab, q: '' }) }, text);
  const size = here.exhibits.reduce((sum, item) => sum + item.size, 0);
  return [
    make('section', {}, make('h2', {}, 'The whole case'), make('p', {}, here.exhibits.length ? `${count(here.exhibits.length, 'exhibit')}, ${bytes(size)}` : 'No evidence yet'),
      here.exhibits.length > 0 && make('p', { class: 'soft' }, here.exhibits.length > 1 ? 'Choose a marker to look at one exhibit alone.' : 'Choose the marker to see its hashes and results.')),
    findings.length > 0 && make('section', {}, make('h3', {}, 'Findings'), measure(judged, findings.length), make('p', {}, `${judged.toLocaleString('en')} of ${count(findings.length, 'finding')} judged`), LEVELS.some(name => levels[name]) && make('p', {}, levelsInWords(levels))),
    threads.length > 0 && make('section', {}, make('h3', {}, 'Connections'), make('p', {}, to('links', count(threads.length, 'value')), threads.length === 1 ? ' turns up in more than one exhibit' : ' turn up in more than one exhibit')),
    failed.length > 0 && make('section', {}, make('h3', {}, 'Did not finish'), make('ul', { class: 'results' }, failed.slice(0, 6).map(job => make('li', {}, marker(number(job), look => move({ exhibit: look })), ' ', make('a', { href: `${base}/web/jobs/${job.id}` }, job.module)))), failed.length > 6 && make('p', { class: 'soft' }, `and ${failed.length - 6} more`)),
    make('section', {}, make('h3', {}, 'Custody'), make('p', {}, custody.whole ? make('span', { class: 'confirmed-mark' }, 'The chain is whole') : make('span', { class: 'worst', data: { worst: 'critical' } }, 'The chain is broken'), ', ', to('custody', count(custody.entries.length, 'entry', 'entries'))))];
}

export async function draw() {
  const item = chosen(), mine = turn += 1;
  let inside;
  try {
    inside = await (item ? exhibit(item) : wholeCase());
  } catch (error) {
    inside = trouble(error, draw);
  }
  if (mine !== turn) return;
  find('card').setAttribute('aria-label', item ? 'The chosen exhibit' : 'The whole case');
  fill(title, item ? [marker(item.number), make('span', {}, 'About this exhibit')] : 'About the whole case');
  fill(content, inside);
}

export const listen = refresh => { changed = refresh; };

export function changeWindow(item) {
  const remove = isAdmin && make('button', { type: 'button', class: 'danger', onclick: () => { close(); deleteWindow(item); } }, 'Delete the case');
  const close = formWindow(item.closed_at ? {
    title: 'This case is closed', action: 'Open the case again', more: remove,
    inside: make('p', {}, 'Its name, its exhibits and its findings stay as they are. Open it again to go on working on it.'),
    save: () => closeCase(false),
  } : {
    title: 'Change the case', action: 'Save',
    inside: [make('label', {}, 'Name', make('input', { name: 'name', required: true, maxLength: 200, value: item.name, autocomplete: 'off' })),
      make('label', {}, 'What is it about?', make('textarea', { name: 'note', rows: 5, maxLength: 20000 }, item.note ?? ''), make('small', {}, 'Stands on the first page of the report'))],
    more: [make('button', { type: 'button', onclick: ({ currentTarget }) => busy(currentTarget, () => closeCase(true)) }, 'Close the case'), remove],
    save: async ({ name, note }) => { await ask('', { method: 'PATCH', json: { name, note } }); location.reload(); },
  });
}

export async function closeCase(closed) {
  await ask('', { method: 'PATCH', json: { closed } });
  location.reload();
}

function deleteWindow(item) {
  formWindow({
    title: 'Delete the case', action: 'Delete it for good', cancel: 'Keep it', danger: true,
    inside: [make('p', {}, `This removes ${count(here.exhibits.length, 'exhibit')}, all results and the custody log. Nothing brings them back, so export the case first if anyone may ask for it.`),
      make('p', {}, 'Type the name of the case: ', make('strong', {}, named(item.name))),
      make('label', {}, 'Name of the case', make('input', { name: 'name', required: true, autocomplete: 'off' }))],
    save: async ({ name }) => { await ask('', { method: 'DELETE', json: { name: name.trim() } }); go('/web'); },
  });
}

export function exportWindow() {
  formWindow({
    title: 'Export the case', action: 'Export',
    inside: [make('p', {}, 'You get one ZIP file with the report, the timeline, all results, the custody log and a list of checksums. The checksums show later whether anything was changed.'),
      isAdmin && make('label', { class: 'tick' }, make('input', { type: 'checkbox', name: 'evidence' }), make('span', {}, 'Include the evidence files themselves', make('small', {}, `Adds ${bytes(here.exhibits.reduce((sum, item) => sum + item.size, 0))} before packing`)))],
    save: async ({ evidence }) => { await save(`/api/cases/${id}/export?evidence=${Boolean(evidence)}`, `${find('name').textContent.trim()}.zip`); say('The export is being packed and goes to your downloads'); },
  });
}
