import { busy, capital, count, fill, formWindow, make, marker, mayEdit, nothing, readOn, say } from '../base.js';
import { ask, chosen, here, look, move, query } from './here.js';
import { current } from './findings.js';
import { inWords, rangeInWords } from './scale.js';

const STEP = 200;
const KINDS = { login: 'Sign-in', run: 'Program', usb: 'USB stick' };
const kinds = new Set();

const kindInWords = kind => KINDS[kind] ?? capital(kind);

function readable(detail) {
  try {
    const found = JSON.parse(detail);
    return found && typeof found === 'object' ? Object.entries(found).map(([name, value]) => `${name}: ${typeof value === 'object' ? JSON.stringify(value) : value}`).join('\n') : String(found);
  } catch {
    return detail;
  }
}

function event(item, reload) {
  const remove = ({ currentTarget }) => busy(currentTarget, async () => { await ask(`/timeline/${item.id}`, { method: 'DELETE' }); say('The event is off the timeline'); await reload(); });
  return make('li', { class: `event${item.author ? ' by-hand' : ''}` },
    make('time', { class: 'when', dateTime: item.time, title: item.zone_known ? null : 'Stored without its time zone, so it may be off by some hours' }, item.time.slice(11, 19), !item.zone_known && '*'),
    marker(item.number, look) ?? make('span'),
    item.detail ? make('details', {}, make('summary', {}, make('span', {}, item.what)), make('pre', {}, readable(item.detail)))
      : make('div', {}, item.what, item.author && make('small', {}, `Added by ${item.author} `, mayEdit && make('button', { type: 'button', class: 'link', 'aria-label': `Remove the event: ${item.what}`, onclick: remove }, 'Remove'))),
    make('small', {}, kindInWords(item.kind)));
}

const finding = item => make('li', { class: 'event is-finding', data: { worst: item.severity } },
  make('time', { class: 'when', dateTime: item.time }, item.time.slice(11, 19)), marker(item.number, look) ?? make('span'),
  make('div', {}, make('span', { class: 'worst' }, capital(item.severity)), item.title), make('small', {}, 'Finding'));

function addWindow(reload) {
  formWindow({
    title: 'Add an event', action: 'Add the event',
    inside: [make('p', { class: 'soft' }, 'For things that no file knows, such as a phone call or the moment the power went out.', chosen() && ` It will belong to exhibit ${here.exhibit}.`),
      make('label', {}, 'When, in UTC', make('input', { name: 'time', type: 'datetime-local', step: 1, required: true })),
      make('label', {}, 'What happened', make('textarea', { name: 'what', rows: 3, required: true, maxLength: 2000 }))],
    save: async ({ time, what }) => { await ask('/timeline', { method: 'POST', json: { time: `${time}Z`, what, evidence_id: chosen()?.id } }); say('The event is on the timeline'); await reload(); },
  });
}

export async function show(stage, changed) {
  const filter = make('div', { class: 'kinds', role: 'group', 'aria-label': 'Kinds of events' });
  const body = make('div');
  const more = make('button', { type: 'button', onclick: ({ currentTarget }) => busy(currentTarget, async () => {
    const first = body.querySelectorAll('.event').length;
    append(await load(shown));
    readOn(body.querySelectorAll('.event')[first]);
  }) });
  let day = '', list, shown = 0, notes = [], turn = 0;

  const load = async offset => {
    const wanted = [...kinds].filter(name => name !== 'finding');
    const told = await ask(`/timeline${query({ kind: wanted.join(','), limit: STEP, offset })}`);
    return kinds.size && !wanted.length ? { ...told, total: 0, events: [] } : told;
  };
  const line = (time, node) => {
    if (time.slice(0, 10) !== day) {
      day = time.slice(0, 10);
      list = make('ol', { class: 'events' });
      body.append(make('h2', { class: 'day' }, inWords(day)), list);
    }
    list.append(node);
  };
  /** Findings stand between the events, at the moment they are about. */
  const append = ({ total, events }) => {
    shown += events.length;
    for (const item of events) {
      while (notes.length && notes[0].time.slice(0, 19) <= item.time.slice(0, 19)) line(notes[0].time, finding(notes.shift()));
      line(item.time, event(item, changed));
    }
    more.hidden = shown >= total;
    if (more.hidden) for (const item of notes.splice(0)) line(item.time, finding(item));
    more.textContent = `Show ${Math.min(STEP, total - shown).toLocaleString('en')} more of ${count(total - shown, 'event')}`;
  };
  const empty = () => {
    if (kinds.size) return nothing('None of these kinds here', 'There may be other events.', make('button', { type: 'button', onclick: () => { kinds.clear(); draw(); } }, 'Show every kind'));
    if (here.from) return nothing(`Nothing in ${rangeInWords(here.from, here.to)}`, 'Choose another part of the scale.', make('button', { type: 'button', onclick: () => move({ from: null, to: null }) }, 'Show all times'));
    return nothing('No times yet', 'Every file that carries dates adds its events here: visits, sign-ins, mails, changes, connections.');
  };
  const draw = async () => {
    const mine = turn += 1;
    const [first, findings] = await Promise.all([load(0), current()]);
    if (mine !== turn) return;
    const dated = findings.filter(({ time, status }) => time && status !== 'dismissed').sort((a, b) => a.time.localeCompare(b.time));
    const names = [...(dated.length ? [['finding', dated.length]] : []), ...Object.entries(first.kinds).sort((a, b) => b[1] - a[1])];
    fill(filter, names.length > 1 && names.map(([name, number]) => make('button', { type: 'button', class: 'small', 'aria-pressed': String(kinds.has(name)), data: { key: `kind-${name}` }, onclick: () => { kinds.has(name) ? kinds.delete(name) : kinds.add(name); busy(null, draw); } }, `${kindInWords(name)} ${number.toLocaleString('en')}`)));
    notes = !kinds.size || kinds.has('finding') ? dated : [];
    [day, shown] = ['', 0];
    fill(body, !first.total && !notes.length && empty());
    append(first);
    return names;
  };
  const names = await draw();
  if ([...kinds].some(kind => !names?.some(([name]) => name === kind))) {
    kinds.clear();
    await draw();
  }
  fill(stage, (names?.length > 1 || mayEdit) && make('div', { class: 'bar' }, filter, mayEdit && make('button', { type: 'button', class: 'small right', data: { key: 'add' }, onclick: () => addWindow(changed) }, 'Add an event')),
    names?.length > 0 && make('p', { class: 'soft' }, 'All times are UTC. An asterisk marks a time that was stored without its time zone.'), body, make('p', { class: 'buttons' }, more));
}
