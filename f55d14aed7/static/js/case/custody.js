import { clock, copy, count, fill, make, readOn } from '../base.js';
import { know } from './here.js';

const STEP = 100;

/** Twenty entries in a row that say the same are one line with a number. */
function folded(entries) {
  const lines = [];
  for (const entry of entries) {
    const last = lines.at(-1);
    if (last && last.what === entry.what && last.who === entry.who) Object.assign(last, { times: last.times + 1, from: entry.time });
    else lines.push({ ...entry, times: 1, from: entry.time });
  }
  return lines;
}

export async function show(stage) {
  const { whole, reason, entries, last } = await know('/custody');
  const lines = folded(entries.toReversed());
  const body = make('tbody');
  const more = make('button', { type: 'button', class: 'small', onclick: () => { const first = body.rows.length; grow(); readOn(body.rows[first]); } });
  const grow = () => {
    body.append(...lines.slice(body.rows.length, body.rows.length + STEP).map(({ time, from, who, what, hash, times }) => make('tr', {}, make('td', { class: 'when soft', title: times > 1 ? `Since ${clock(from)}` : null }, clock(time)), make('td', {}, who), make('td', { title: `Hash ${hash}` }, what, times > 1 && make('span', { class: 'soft' }, ` (${times} times)`)))));
    more.hidden = body.rows.length >= lines.length;
    more.textContent = `Show ${Math.min(STEP, lines.length - body.rows.length)} more of ${lines.length - body.rows.length}`;
  };
  grow();
  fill(stage, make('div', { class: 'chain' },
    make('p', {}, whole ? [make('span', { class: 'confirmed-mark' }, 'The chain is whole.'), ` Every entry carries the hash of the one before it, and all ${count(entries.length, 'entry', 'entries')} fit.`]
      : [make('span', { class: 'worst', data: { worst: 'critical' } }, 'The chain is broken.'), ` The log is no longer the way EviForge wrote it: ${reason}.`]),
    last && make('p', { class: 'soft' }, 'Write down the hash of the last entry somewhere else, and nobody can swap the whole log unnoticed.'),
    last && make('button', { type: 'button', class: 'hash', title: 'Copy', 'aria-label': `Copy the last hash ${last}`, onclick: () => copy(last) }, last)),
  make('table', { class: 'log' }, make('thead', {}, make('tr', {}, ['Time (UTC)', 'Who', 'What'].map(text => make('th', {}, text)))), body), make('p', { class: 'buttons' }, more));
}
