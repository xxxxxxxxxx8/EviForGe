import { count, fill, find, make } from '../base.js';
import { ask, here, move, query } from './here.js';

const node = find('scale');
const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
/** For each unit: how much of the date names the longer piece that one black or white bar stands for. */
const BAR = { second: 18, '10 seconds': 16, minute: 15, '10 minutes': 13, hour: 10, day: 7, month: 4, year: 3 };

/** A piece of time the way people say it: 14 March 2026, 02:1x becomes 02:10. */
export function inWords(piece) {
  const [date, time] = piece.split('T');
  const [year, month, day] = date.split('-');
  const words = [day && Number(day), month && MONTHS[month - 1], year.padEnd(4, '0')].filter(Boolean).join(' ');
  if (!time) return year.length < 4 ? `${words}s` : words;
  return `${words}, ${time.length === 2 ? `${time}:00` : time.padEnd(time.length > 5 ? 8 : 5, '0')}`;
}

function label(piece, before) {
  const [date, time] = piece.split('T');
  if (!time) return piece.length === 7 ? `${MONTHS[piece.slice(5) - 1].slice(0, 3)} ${piece.slice(0, 4)}` : piece.length === 10 ? `${Number(piece.slice(8))} ${MONTHS[piece.slice(5, 7) - 1].slice(0, 3)}` : piece.padEnd(4, '0');
  const clock = time.length === 2 ? `${time}:00` : time.padEnd(time.length > 5 ? 8 : 5, '0');
  return before?.startsWith(date) ? clock : `${Number(date.slice(8))} ${MONTHS[date.slice(5, 7) - 1].slice(0, 3)}, ${clock}`;
}

let everything = false;

export async function draw() {
  const { unit, pieces, earlier, later } = await ask(`/scale${query({ everything, most: Math.max(24, Math.min(150, Math.round((node.parentElement.clientWidth || 1200) / 8))) })}`);
  node.hidden = !pieces.length;
  if (!pieces.length) return;
  const most = Math.max(...pieces.map(piece => piece.count), 1);
  const bars = [];
  for (const { at } of pieces) {
    const name = at.slice(0, BAR[unit]);
    if (bars.at(-1)?.name === name) bars.at(-1).span += 1;
    else bars.push({ name, span: 1 });
  }
  const every = Math.ceil(bars.length / (node.clientWidth > 700 ? 9 : 4));
  const dates = [];
  bars.forEach(({ name, span }, place) => (place % every ? dates.at(-1).span += span : dates.push({ name, span })));
  const beyond = (number, words) => number > 0 && make('span', {}, `${count(number, 'event')} ${words}`);
  fill(node,
    make('div', { class: 'bars' }, pieces.map(({ at, count: number, worst }) => make('button', {
      type: 'button', disabled: !number, title: number ? `${inWords(at)}: ${count(number, 'event')}` : '', 'aria-label': `${inWords(at)}: ${count(number, 'event')}`, data: worst ? { worst } : {},
      onclick: () => move({ tab: here.tab === 'findings' ? 'findings' : 'timeline', from: at, to: at }),
    }, make('i', { vars: { share: number ? Math.max(.08, Math.sqrt(number / most)) : 0 } })))),
    make('div', { class: 'rule', 'aria-hidden': 'true' }, bars.map(({ span }) => make('i', { vars: { span } }))),
    make('div', { class: 'dates', 'aria-hidden': 'true' }, dates.map(({ name, span }, place) => make('span', { vars: { span } }, label(name, dates[place - 1]?.name)))),
    !here.from && (everything || earlier + later > 0) && make('div', { class: 'beyond' }, beyond(earlier, 'earlier') || make('span'),
      make('button', { type: 'button', class: 'link', onclick: () => { everything = !everything; draw(); } }, everything ? 'Measure around the findings' : 'Measure everything'), beyond(later, 'later') || make('span')));
}
