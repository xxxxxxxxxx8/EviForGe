import { clock, count, fill, level, make, marker } from '../base.js';
import { ask, here, move } from './here.js';
import { openFile } from './files.js';

const part = (title, rows) => rows.length > 0 && [make('h2', { class: 'day' }, title), make('ol', { class: 'events' }, rows)];
const row = (left, number, ...right) => make('li', { class: 'event' }, make('span', { class: 'when' }, left), make('span', {}, marker(number)), make('div', {}, right));

export async function show(panel) {
  const { findings, events, values, files } = await ask(`/search?q=${encodeURIComponent(here.q)}`);
  const found = findings.length + events.length + values.length + files.length;
  const open = file => { openFile(file.path); move({ tab: 'files', q: '' }); };
  fill(panel, found
    ? [part(count(findings.length, 'finding'), findings.map(item => row(level(item.severity), item.number, make('strong', {}, item.title), make('p', { class: 'soft' }, item.why)))),
      part(count(events.length, 'event'), events.map(item => row(clock(item.time).slice(0, 10), item.number, item.what, make('small', {}, `${item.time.slice(11, 19)} UTC`)))),
      part(count(values.length, 'value'), values.map(({ type, value, numbers }) => row(type, null, make('code', {}, value), ' ', numbers.map(number => [marker(number), ' '])))),
      part(`In ${count(files.length, 'result file')}`, files.map(file => row(file.module, file.number, make('button', { type: 'button', class: 'quiet', onclick: () => open(file) }, `${count(file.count, 'place')} in ${file.path.split('/').at(-1).replace(/^[0-9a-f-]{36}/, file.module)}`), file.excerpts.map(text => make('p', {}, make('code', {}, text))))))]
    : make('div', { class: 'nothing' }, make('h2', {}, `Nothing contains “${here.q}”`), make('p', {}, 'The search looks at findings, events, known values and result files. Try a shorter part of the word.')));
}
