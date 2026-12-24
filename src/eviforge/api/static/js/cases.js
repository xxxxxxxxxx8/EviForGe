import { LEVELS, api, base, busy, count, find, fill, go, levelsInWords, make, marker, onSubmit, openWindow, save } from './base.js';

const list = find('cases');
let cases = [];

const weight = ({ findings }) => LEVELS.reduce((sum, name) => sum * 1000 + (findings[name] ?? 0), 0);
const ORDER = {
  newest: (a, b) => b.created_at.localeCompare(a.created_at),
  findings: (a, b) => weight(b) - weight(a),
  name: (a, b) => a.name.localeCompare(b.name),
};

function line(item) {
  const levels = levelsInWords(item.findings);
  return make('li', { class: `sheet${item.closed_at ? ' closed' : ''}` },
    make('div', {},
      make('a', { href: `${base}/web/cases/${item.id}` }, item.name),
      item.note && make('p', { class: 'about soft' }, item.note)),
    make('div', { class: 'standing' },
      make('span', {}, item.jobs_running ? 'Working on it' : levels.length ? levels : item.evidence ? 'Nothing found' : 'No evidence yet'),
      item.evidence > 0 && make('span', { role: 'img', 'aria-label': count(item.evidence, 'exhibit') }, Array.from({ length: Math.min(item.evidence, 8) }, (_, place) => marker(place + 1)), item.evidence > 8 && ` and ${item.evidence - 8} more`),
      make('span', { class: 'soft when' }, item.closed_at ? `closed ${item.closed_at.slice(0, 10)}` : item.created_at.slice(0, 10))));
}

function draw() {
  const words = find('find').value.trim().toLowerCase();
  const shown = cases.filter(item => `${item.name} ${item.note ?? ''} ${item.id}`.toLowerCase().includes(words)).sort(ORDER[find('sort').value]);
  find('tools').hidden = cases.length < 4;
  find('exportSnapshotBtn').hidden = !cases.length;
  find('sampleBtn').hidden = cases.some(item => item.sample);
  if (shown.length) return fill(list, shown.map(line));
  return fill(list, make('li', { class: 'nothing' },
    make('h2', {}, cases.length ? 'No case has these words' : 'The bench is empty'),
    make('p', {}, cases.length ? 'Try a shorter part of the name.' : 'Open a case and drop files into it: a disk image, a mail, a log, a capture, a registry hive. EviForge examines them at once.')));
}

async function load() {
  cases = await api('/cases');
  draw();
  if (cases.some(item => item.jobs_running)) setTimeout(load, 2000);
}

find('find').oninput = draw;
find('sort').onchange = draw;
find('openCreateCaseBtn').onclick = () => openWindow(find('createCaseModal'));
onSubmit(find('newCase'), async ({ name, note }) => go(`/web/cases/${(await api('/cases', { method: 'POST', json: { name, note } })).id}`));
find('sampleBtn').onclick = ({ currentTarget }) => busy(currentTarget, async () => go(`/web/cases/${(await api('/cases/sample', { method: 'POST' })).id}`));
find('exportSnapshotBtn').onclick = () => {
  const address = URL.createObjectURL(new Blob([JSON.stringify(cases, null, 2)], { type: 'application/json' }));
  make('a', { href: address, download: `cases-${new Date().toISOString().slice(0, 10)}.json` }).click();
};
busy(null, load);
