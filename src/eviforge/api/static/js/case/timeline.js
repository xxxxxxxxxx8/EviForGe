import { count, fill, make, marker, mayEdit, onSubmit, openWindow, busy } from '../base.js';
import { ask, chosen, here, query } from './here.js';
import { inWords } from './scale.js';

const STEP = 200;
const kinds = new Set();

function event(item, reload) {
  const text = item.detail
    ? make('details', {}, make('summary', {}, item.what), make('pre', {}, readable(item.detail)))
    : make('div', {}, item.what, item.author && make('small', {}, `added by ${item.author} `, mayEdit && make('button', { type: 'button', class: 'quiet', onclick: ({ currentTarget }) => busy(currentTarget, async () => { await ask(`/timeline/${item.id}`, { method: 'DELETE' }); reload(); }) }, 'Remove')));
  return make('li', { class: `event${item.author ? ' by-hand' : ''}` },
    make('time', { class: 'when', dateTime: item.time, title: item.zone_known ? 'UTC' : 'Stored without its time zone, so it may be off by some hours' }, item.time.slice(11, 19), !item.zone_known && '*'), make('span', {}, marker(item.number)), text);
}

function readable(detail) {
  try {
    const found = JSON.parse(detail);
    return typeof found === 'object' ? Object.entries(found).map(([name, value]) => `${name}: ${typeof value === 'object' ? JSON.stringify(value) : value}`).join('\n') : String(found);
  } catch {
    return detail;
  }
}

function addEvent(reload) {
  const form = make('form', { class: 'sheet dialog', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Add an event' },
    make('h2', {}, 'Add an event'), make('p', { class: 'soft' }, 'For things that no file knows, such as a phone call or the moment the power went out.'),
    make('label', {}, 'When, in UTC', make('input', { name: 'time', type: 'datetime-local', step: 1, required: true })),
    make('label', {}, 'What happened', make('textarea', { name: 'what', rows: 3, required: true, maxLength: 2000 })),
    make('p', { class: 'wrong', role: 'alert' }), make('div', { class: 'buttons' }, make('button', { class: 'main' }, 'Add the event'), make('button', { type: 'button', class: 'quiet', 'data-close': true }, 'Cancel')));
  const close = openWindow(form);
  onSubmit(form, async ({ time, what }) => { await ask('/timeline', { method: 'POST', json: { time: `${time}Z`, what, evidence_id: chosen()?.id } }); close(); reload(); });
}

export async function show(panel, reload) {
  const load = offset => ask(`/timeline${query({ kind: [...kinds].join(','), limit: STEP, offset })}`);
  const first = await load(0);
  const body = make('div');
  let day = '', list, shown = 0;
  const append = events => {
    for (const item of events) {
      if (item.time.slice(0, 10) !== day) {
        day = item.time.slice(0, 10);
        list = make('ol', { class: 'events' });
        body.append(make('h2', { class: 'day' }, inWords(day)), list);
      }
      list.append(event(item, reload));
    }
    shown += events.length;
    more.hidden = shown >= first.total;
    more.textContent = `Show ${Math.min(STEP, first.total - shown)} more of ${count(first.total - shown, 'event')}`;
  };
  const more = make('button', { type: 'button', onclick: ({ currentTarget }) => busy(currentTarget, async () => append((await load(shown)).events)) });
  const names = Object.entries(first.kinds).sort((a, b) => b[1] - a[1]);
  const pick = ([name, number]) => make('label', {}, make('input', { type: 'checkbox', checked: kinds.has(name), onchange: ({ target }) => { target.checked ? kinds.add(name) : kinds.delete(name); reload(); } }), `${name} (${number.toLocaleString('en')})`);
  fill(panel,
    make('div', { class: 'bar' }, names.length > 1 && names.map(pick), make('button', { type: 'button', class: 'quiet right', data: { edit: '' }, onclick: () => addEvent(reload) }, 'Add an event')),
    first.total ? [body, make('p', { class: 'buttons' }, more), make('p', { class: 'soft' }, 'All times are UTC. An asterisk marks a time that was stored without its time zone.')]
      : make('div', { class: 'nothing' }, make('h2', {}, here.from ? 'Nothing in this moment' : 'No times yet'), make('p', {}, here.from ? 'Choose another part of the scale, or look at the whole case.' : 'Every file that carries dates adds its events here: visits, logins, mails, changes, connections.')));
  append(first.events);
}
