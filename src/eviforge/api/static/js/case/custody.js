import { clock, copy, count, fill, make } from '../base.js';
import { ask } from './here.js';

export async function show(panel) {
  const { whole, reason, entries, last } = await ask('/custody');
  fill(panel,
    make('p', { class: 'bar' }, whole ? [make('strong', { class: 'confirmed-mark' }, 'The chain is whole.'), ` Every entry carries the hash of the one before it, and all ${count(entries.length, 'entry', 'entries')} fit.`]
      : [make('strong', { class: 'worst', data: { worst: 'critical' } }, 'The chain is broken.'), ` An entry was changed or removed: ${reason}`]),
    make('div', { class: 'wide' }, make('table', {}, make('thead', {}, make('tr', {}, ['Time (UTC)', 'Who', 'What'].map(text => make('th', {}, text)))),
      make('tbody', {}, entries.toReversed().map(entry => make('tr', {}, make('td', { class: 'when' }, clock(entry.time)), make('td', {}, entry.who), make('td', { title: entry.hash }, entry.what)))))),
    last && make('p', { class: 'soft' }, 'Write down the hash of the last entry somewhere else, and nobody can swap the whole log unnoticed: ', make('button', { type: 'button', class: 'hash', title: 'Copy', onclick: () => copy(last) }, last)));
}
