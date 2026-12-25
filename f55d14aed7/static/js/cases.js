import { LEVELS, api, base, busy, count, find, fill, formWindow, go, levelsInWords, make, marker, mayEdit, named, nothing, trouble } from './base.js';

const list = find('cases');
let cases = [];

const weight = ({ findings }) => LEVELS.reduce((sum, name) => sum * 10000 + (findings[name] ?? 0), 0);
const ORDER = {
  newest: (a, b) => b.created_at.localeCompare(a.created_at),
  findings: (a, b) => weight(b) - weight(a),
  name: (a, b) => a.name.localeCompare(b.name, undefined, { numeric: true }),
};

/** Today, yesterday, or the date. */
function day(time) {
  const date = new Date(`${time.slice(0, 19)}Z`), midnight = new Date().setHours(0, 0, 0, 0);
  if (date >= midnight) return 'today';
  if (date >= midnight - 864e5) return 'yesterday';
  return `on ${date.toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' })}`;
}

function line(item) {
  const levels = levelsInWords(item.findings);
  const shown = item.evidence > 6 ? 4 : item.evidence;
  return make('li', {},
    make('div', {},
      make('a', { href: `${base}/web/cases/${item.id}` }, named(item.name)),
      item.note && make('p', { class: 'about soft', dir: 'auto' }, item.note)),
    item.evidence ? make('div', { class: 'markers', role: 'img', 'aria-label': count(item.evidence, 'exhibit') }, Array.from({ length: shown }, (_, place) => marker(place + 1)), item.evidence > shown && make('span', {}, ` and ${item.evidence - shown} more`)) : make('div', { class: 'soft' }, 'No evidence yet'),
    make('div', { class: 'standing' }, item.jobs_running ? 'Being examined' : levels.length ? levels : item.evidence > 0 && 'Nothing found', make('small', {}, item.closed_at ? `Closed ${day(item.closed_at)}` : `Opened ${day(item.created_at)}`)));
}

const register = items => make('ol', { class: 'sheet cases' }, items.map(line));

function draw() {
  const words = find('find').value.trim().toLowerCase();
  const shown = cases.filter(item => `${item.name} ${item.note ?? ''} ${item.id}`.toLowerCase().includes(words)).sort(ORDER[find('sort').value]);
  find('tools').hidden = cases.length < 5;
  find('exportSnapshotBtn').hidden = !cases.length;
  find('sampleBtn').hidden = cases.some(item => item.sample);
  find('number').textContent = words ? count(shown.length, 'case') : '';
  if (!cases.length) return fill(list, find('empty').content.cloneNode(true), !mayEdit && make('p', { class: 'nothing' }, 'Nobody has opened a case in this workspace.'));
  if (!shown.length) return fill(list, make('div', { class: 'sheet padded' }, nothing('No case has these words', 'The search looks at names and notes. Try a shorter part of the word.')));
  const open = shown.filter(item => !item.closed_at), closed = shown.filter(item => item.closed_at);
  fill(list, open.length > 0 && register(open), closed.length > 0 && [make('h2', { class: 'part' }, 'Closed'), register(closed)]);
}

async function load() {
  try {
    cases = await api('/cases');
  } catch (error) {
    return fill(list, trouble(error, load));
  }
  draw();
  if (cases.some(item => item.jobs_running)) setTimeout(load, 2000);
}

find('find').oninput = draw;
find('sort').onchange = draw;
find('openCreateCaseBtn').onclick = () => formWindow({
  title: 'Open a case', action: 'Open the case',
  inside: [make('label', {}, 'Name', make('input', { name: 'name', required: true, maxLength: 200, autocomplete: 'off' })),
    make('label', {}, 'What is it about?', make('textarea', { name: 'note', rows: 4, maxLength: 20000 }), make('small', {}, 'Stands on the first page of the report. You can change both later.'))],
  save: async ({ name, note }) => go(`/web/cases/${(await api('/cases', { method: 'POST', json: { name, note } })).id}`),
});
find('sampleBtn').onclick = ({ currentTarget }) => busy(currentTarget, async () => go(`/web/cases/${(await api('/cases/sample', { method: 'POST' })).id}`));
find('exportSnapshotBtn').onclick = () => {
  const address = URL.createObjectURL(new Blob([JSON.stringify(cases, null, 2)], { type: 'application/json' }));
  make('a', { href: address, download: `cases-${new Date().toISOString().slice(0, 10)}.json` }).click();
  setTimeout(() => URL.revokeObjectURL(address), 60000);
};
load();
