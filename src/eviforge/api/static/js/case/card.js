import { base, busy, bytes, clock, copy, count, fill, find, go, isAdmin, make, marker, onSubmit, openWindow, save, say } from '../base.js';
import { ask, chosen, here, id, move } from './here.js';
import { openFile } from './files.js';

const node = find('card');

const hash = (name, value) => make('button', { type: 'button', class: 'hash', title: `Copy the ${name}`, onclick: () => copy(value) }, `${name} ${value}`);

function noteWindow(item, reload) {
  const form = make('form', { class: 'sheet dialog', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Note about this exhibit' },
    make('h2', {}, `About exhibit ${item.number}`), make('textarea', { name: 'note', rows: 5, maxLength: 20000, 'aria-label': 'Note' }, item.note ?? ''), make('p', { class: 'soft' }, 'Who handed it over, where it was found, what is special about it. It goes into the report.'),
    make('p', { class: 'wrong', role: 'alert' }), make('div', { class: 'buttons' }, make('button', { class: 'main' }, 'Save the note'), make('button', { type: 'button', class: 'quiet', 'data-close': true }, 'Cancel')));
  const close = openWindow(form);
  onSubmit(form, async ({ note }) => { await ask(`/evidence/${item.id}`, { method: 'PATCH', json: { note } }); close(); reload(); });
}

function result(item) {
  const open = () => { openFile(item.output_files[0]); move({ tab: 'files', exhibit: here.exhibit, q: '' }); };
  const failed = item.status === 'FAILED';
  const name = failed ? make('a', { href: `${base}/web/jobs/${item.job_id}` }, item.module) : item.output_files.length ? make('button', { type: 'button', class: 'link', onclick: open }, item.module) : make('strong', {}, item.module);
  return make('li', {}, name, ' ', failed && make('span', { class: 'worst', data: { worst: 'high' } }, 'failed: '), failed || item.status === 'COMPLETED' ? item.summary : 'waiting');
}

export async function draw(reload, modules) {
  const item = chosen();
  if (!item) return fill(node);
  const about = await ask(`/evidence/${item.id}`);
  const again = ({ currentTarget }) => busy(currentTarget, async () => { await ask(`/evidence/${item.id}/examine`, { method: 'POST' }); reload(); });
  const pick = make('select', { 'aria-label': 'Module' }, make('option', { value: '' }, 'Run one module'), modules.filter(({ requires_evidence }) => requires_evidence).map(({ name, description }) => make('option', { value: name, title: description }, name)));
  pick.onchange = () => pick.value && busy(null, async () => { await ask('/jobs', { method: 'POST', json: { module: pick.value, evidence_id: item.id } }); reload(); });
  const done = about.results.filter(({ skipped }) => !skipped);
  fill(node, make('div', { class: 'sheet padded' },
    make('section', {}, make('h2', {}, marker(item.number), make('span', {}, item.filename)),
      make('p', {}, `${item.kind}, ${bytes(item.size)}`), make('p', { class: 'soft' }, `Added ${clock(item.ingested_at)} UTC`), item.origin && make('p', { class: 'soft' }, `From ${item.origin}`), item.note && make('p', { class: 'remark' }, item.note),
      make('div', { class: 'buttons', data: { edit: '' } }, make('button', { type: 'button', class: 'quiet', onclick: () => noteWindow(item, reload) }, item.note ? 'Change the note' : 'Add a note'),
        isAdmin && make('button', { type: 'button', class: 'quiet', onclick: ({ currentTarget }) => busy(currentTarget, () => save(`/api/cases/${id}/evidence/${item.id}/download`, item.filename)) }, 'Save a copy'))),
    make('section', {}, make('h3', {}, 'Hashes of the copy'), hash('SHA-256', item.hashes.sha256), hash('MD5', item.hashes.md5)),
    make('section', {}, make('h3', {}, done.length ? 'Results' : 'Not examined yet'), make('ul', { class: 'results' }, done.map(result)),
      make('div', { class: 'buttons', data: { edit: '' } }, make('button', { type: 'button', onclick: again }, done.length ? 'Examine it again' : 'Examine it'), make('div', {}, pick)))));
}

export function changeWindow(item) {
  const form = make('form', { class: 'sheet dialog', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Change the case' },
    make('h2', {}, 'Change the case'),
    make('label', {}, 'Name', make('input', { name: 'name', required: true, maxLength: 200, value: item.name, autocomplete: 'off' })),
    make('label', {}, 'What is it about?', make('textarea', { name: 'note', rows: 4, maxLength: 20000 }, item.note ?? '')),
    make('p', { class: 'wrong', role: 'alert' }),
    make('div', { class: 'buttons' }, make('button', { class: 'main' }, 'Save'), make('button', { type: 'button', onclick: ({ currentTarget }) => busy(currentTarget, async () => { await ask('', { method: 'PATCH', json: { closed: !item.closed_at } }); location.reload(); }) }, item.closed_at ? 'Open the case again' : 'Close the case'),
      isAdmin && make('button', { type: 'button', class: 'danger', onclick: () => { close(); deleteWindow(item); } }, 'Delete'), make('button', { type: 'button', class: 'quiet', 'data-close': true }, 'Cancel')));
  const close = openWindow(form);
  onSubmit(form, async ({ name, note }) => { await ask('', { method: 'PATCH', json: { name, note } }); location.reload(); });
}

function deleteWindow(item) {
  const form = make('form', { class: 'sheet dialog', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Delete the case' },
    make('h2', {}, 'Delete the case'), make('p', {}, `This removes ${count(here.exhibits.length, 'exhibit')}, all results and the custody log. Nothing brings them back, so export the case first if anyone may ask for it.`),
    make('label', {}, `Type the name of the case: ${item.name}`, make('input', { name: 'name', required: true, autocomplete: 'off' })),
    make('p', { class: 'wrong', role: 'alert' }), make('div', { class: 'buttons' }, make('button', { class: 'danger' }, 'Delete it for good'), make('button', { type: 'button', class: 'quiet', 'data-close': true }, 'Keep it')));
  openWindow(form);
  onSubmit(form, async ({ name }) => { await ask('', { method: 'DELETE', json: { name } }); go('/web'); });
}

export function exportWindow() {
  const form = make('form', { class: 'sheet dialog', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Export the case' },
    make('h2', {}, 'Export the case'), make('p', {}, 'You get one ZIP file with the report, the timeline, all results, the custody log and a list of checksums. The checksums show later whether anything was changed.'),
    make('label', { class: 'tick' }, make('input', { type: 'checkbox', name: 'evidence' }), 'Include the evidence files themselves'),
    make('p', { class: 'wrong', role: 'alert' }), make('div', { class: 'buttons' }, make('button', { class: 'main' }, 'Export'), make('button', { type: 'button', class: 'quiet', 'data-close': true }, 'Cancel')));
  const close = openWindow(form);
  onSubmit(form, async ({ evidence }) => { await save(`/api/cases/${id}/export?evidence=${Boolean(evidence)}`, `${find('name').textContent}.zip`); close(); say('The export is on its way to your downloads'); });
}
