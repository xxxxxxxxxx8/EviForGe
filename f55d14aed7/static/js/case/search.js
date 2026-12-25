import { bytes, clock, count, fill, level, make, marker, markers, named, nothing } from '../base.js';
import { ask, here, look, move, openFile } from './here.js';
import { kindInWords, value } from './links.js';

const MOST = 100;

/** The text with every hit marked. */
function marked(text) {
  const parts = [], words = here.q.toLowerCase(), low = text.toLowerCase();
  if (low.length !== text.length) return text;
  let at = 0;
  for (let hit = low.indexOf(words); hit >= 0; hit = low.indexOf(words, at)) {
    parts.push(text.slice(at, hit), make('mark', {}, text.slice(hit, hit + words.length)));
    at = hit + words.length;
  }
  return [...parts, text.slice(at)];
}

const part = (one, many, found, line) => found.length > 0 && [make('h2', { class: 'day' }, `${found.length >= MOST ? 'The first ' : ''}${count(found.length, one, many)}`), make('ol', { class: 'events' }, found.map(line))];
const row = (number, inside, more) => make('li', { class: 'event' }, marker(number, look) ?? make('span'), make('div', {}, inside), make('small', { class: 'when' }, more));
const link = (inside, onclick) => make('button', { type: 'button', class: 'link', onclick }, inside);
const minute = time => (time ? { from: time.slice(0, 16), to: time.slice(0, 16) } : { from: null, to: null });

export async function show(stage) {
  if (here.q.length < 2) return fill(stage, nothing('Type a little more', 'The search needs at least two characters.'));
  const { findings, events, values, files } = await ask(`/search?q=${encodeURIComponent(here.q)}`);
  const exhibits = here.exhibits.filter(({ filename, note }) => `${filename} ${note ?? ''}`.toLowerCase().includes(here.q.toLowerCase()));
  if (!findings.length && !events.length && !values.length && !files.length && !exhibits.length) return fill(stage, nothing(`Nothing contains “${here.q}”`, 'The search looks at exhibits, findings, events, values and result files. Try a shorter part of the word.'));
  const to = (tab, item) => () => move({ q: '', tab, exhibit: item.number, ...minute(item.time) });
  fill(stage, make('div', { class: 'hits' },
    part('exhibit', 'exhibits', exhibits, item => row(item.number, link(marked(item.filename), to('findings', item)), `${item.kind}, ${bytes(item.size)}`)),
    part('finding', 'findings', findings, item => row(item.number, [make('div', { class: 'titled' }, level(item.severity), link(marked(item.title), to('findings', item))), item.why && make('p', { class: 'soft' }, marked(item.why))], clock(item.time))),
    part('event', 'events', events, item => row(item.number, link(marked(item.what), to('timeline', item)), clock(item.time))),
    part('value', 'values', values, item => row(null, [value(item.value), ' ', markers(item.numbers.filter(Boolean), look)], kindInWords(item.type))),
    part('result file', 'result files', files, file => row(file.number, [link(file.number ? `${file.module}, exhibit ${file.number}` : named(file.path.split('/').at(-1)), () => openFile(file.path)), file.excerpts.map(text => make('p', {}, make('code', {}, marked(text))))], count(file.count, 'place')))));
}
