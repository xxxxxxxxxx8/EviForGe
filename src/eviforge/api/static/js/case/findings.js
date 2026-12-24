import { LEVELS, busy, clock, count, fill, level, make, marker, mayEdit, onSubmit, openWindow } from '../base.js';
import { ask, chosen, here, inside, query } from './here.js';

const only = { from: 'low', dismissed: false };

function where({ severity, time, place, module, author, status }) {
  const parts = [make('span', { class: 'worst', data: { worst: severity } }, severity[0].toUpperCase() + severity.slice(1)),
    status === 'confirmed' && make('span', { class: 'confirmed-mark' }, 'confirmed'),
    time && make('span', { class: 'when' }, clock(time)),
    place && make('code', {}, place),
    make('span', {}, author ? `written down by ${author}` : `found by ${module}`)].filter(Boolean);
  return make('p', { class: 'where' }, parts.map((part, number) => [number > 0 && ', ', part]));
}

function row(item, redraw) {
  const node = make('li', { class: `finding ${item.status}` });
  const change = json => async ({ currentTarget }) => busy(currentTarget, async () => {
    Object.assign(item, await ask(`/findings/${item.id}`, { method: 'PATCH', json }));
    draw();
    redraw(item);
  });
  const button = (text, json) => make('button', { type: 'button', class: 'quiet', onclick: change(json) }, text);
  const remark = () => {
    const form = make('form', { class: 'sheet dialog', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Note' },
      make('h2', {}, 'Your note'), make('p', { class: 'soft' }, item.title), make('textarea', { name: 'note', rows: 5, maxLength: 20000, 'aria-label': 'Your note' }, item.note ?? ''),
      make('p', { class: 'wrong', role: 'alert' }), make('div', { class: 'buttons' }, make('button', { class: 'main' }, 'Save the note'), make('button', { type: 'button', class: 'quiet', 'data-close': true }, 'Cancel')));
    const close = openWindow(form);
    onSubmit(form, async ({ note }) => { Object.assign(item, await ask(`/findings/${item.id}`, { method: 'PATCH', json: { note } })); draw(); close(); });
  };
  const draw = () => {
    node.className = `finding ${item.status}`;
    fill(node, level(item.severity),
      make('div', {}, make('h3', {}, item.title), item.why && make('p', {}, item.why), where(item), item.note && make('p', { class: 'remark' }, item.note),
        mayEdit && make('div', { class: 'buttons' },
          item.status === 'open' ? [button('Confirm', { status: 'confirmed' }), button('Dismiss', { status: 'dismissed' })] : button('Open again', { status: 'open' }),
          make('button', { type: 'button', class: 'quiet', onclick: remark }, item.note ? 'Change the note' : 'Add a note'))),
      make('div', { class: 'side' }, marker(item.number)));
  };
  draw();
  return node;
}

function writeDown(reload) {
  const form = make('form', { class: 'sheet dialog', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Write down a finding' },
    make('h2', {}, 'Write down a finding'),
    make('p', { class: 'soft' }, chosen() ? `It will belong to exhibit ${here.exhibit}.` : 'It will belong to the whole case. Choose an exhibit first if it comes from one file.'),
    make('label', {}, 'What did you find?', make('input', { name: 'title', required: true, maxLength: 500, autocomplete: 'off' })),
    make('label', {}, 'Why does it matter?', make('textarea', { name: 'why', rows: 4 })),
    make('label', {}, 'How serious is it?', make('select', { name: 'severity' }, [...LEVELS].reverse().map(name => make('option', { selected: name === 'medium' }, name)))),
    make('p', { class: 'wrong', role: 'alert' }), make('div', { class: 'buttons' }, make('button', { class: 'main' }, 'Write it down'), make('button', { type: 'button', class: 'quiet', 'data-close': true }, 'Cancel')));
  const close = openWindow(form);
  onSubmit(form, async ({ title, why, severity }) => { await ask('/findings', { method: 'POST', json: { title, why, severity, evidence_id: chosen()?.id } }); close(); reload(); });
}

export async function show(panel, reload) {
  const all = (await ask(`/findings${query({ start: null, end: null })}`)).findings.filter(({ time }) => inside(time));
  const list = make('ol', { class: 'findings' });
  const draw = () => {
    const dismissed = all.filter(({ status }) => status === 'dismissed').length;
    const shown = all.filter(item => LEVELS.indexOf(item.severity) <= LEVELS.indexOf(only.from) && (only.dismissed || item.status !== 'dismissed'));
    fill(list, shown.map(item => row(item, draw)));
    hidden.hidden = !dismissed;
    hidden.lastChild.textContent = ` Show ${count(dismissed, 'dismissed one', 'dismissed ones')}`;
    empty.hidden = shown.length > 0;
  };
  const hidden = make('label', {}, make('input', { type: 'checkbox', checked: only.dismissed, onchange: ({ target }) => { only.dismissed = target.checked; draw(); } }), make('span'));
  const strength = make('select', { 'aria-label': 'How serious', onchange: ({ target }) => { only.from = target.value; draw(); } },
    [['low', 'Everything'], ['medium', 'Medium and worse'], ['high', 'High and worse'], ['critical', 'Only critical']].map(([value, text]) => make('option', { value, selected: value === only.from }, text)));
  const examined = here.exhibits.some(item => item.examined || item.running);
  const empty = make('div', { class: 'nothing' },
    make('h2', {}, all.length ? 'Nothing at this level' : examined ? 'Nothing suspicious' : 'Nothing examined yet'),
    make('p', {}, all.length ? 'Choose “Everything” to see the rest.' : examined ? 'The rules found nothing here. That is no proof that nothing happened, so look at the timeline and the files too.' : 'Add a file above, and what EviForge finds in it shows up here.'));
  fill(panel, make('div', { class: 'bar' }, make('div', {}, strength), hidden, make('button', { type: 'button', class: 'quiet right', data: { edit: '' }, onclick: () => writeDown(reload) }, 'Write one down')), list, empty);
  draw();
}
