import { count, fill, find, make } from '../base.js';
import { ask, here, move, query } from './here.js';

const node = find('scale');
const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
/** The parts of the rule follow the calendar. For each unit: how much of the date names a longer piece of time, the longest first. */
const PARTS = { second: [16, 18, 19], '10 seconds': [16, 18], minute: [13, 15, 16], '10 minutes': [13, 15], hour: [10, 12, 13], day: [7, 9, 10], month: [4, 7], year: [3, 4] };
const LENGTHS = [19, 18, 16, 15, 13, 10, 7, 4];
const ruler = document.createElement('canvas').getContext('2d');

const hours = time => (time.length === 2 ? `${time}:00` : time.padEnd(time.length > 5 ? 8 : 5, '0'));

/** A piece of time the way people say it: 2026-03-14T02:1 becomes 14 March 2026, 02:10. */
export function inWords(piece) {
  const [date, time] = piece.split('T');
  const [year, month, day] = date.split('-');
  const words = [day && Number(day), month && MONTHS[month - 1], year.length < 4 ? `${year.padEnd(4, '0')}s` : year].filter(Boolean).join(' ');
  return time ? `${words}, ${hours(time)}` : words;
}

/** The end belongs to the range: from 02:1 to 02:3 means until 02:39. */
export function rangeInWords(from, to) {
  const [day, time] = to.split('T'), start = inWords(from);
  if (!time) return from === to ? start : `${start} to ${inWords(to)}`;
  const last = time.length === 2 ? `${time}:59` : time.length % 3 === 1 ? `${time}9` : time;
  const end = from.startsWith(day) ? last : inWords(`${day}T${last}`);
  return from.startsWith(day) && start.endsWith(` ${end}`) ? start : `${start} to ${end}`;
}

/** The next longer piece that holds the whole range, or nothing when that is everything. */
function wider(from, to) {
  let same = 0;
  while (same < from.length && from[same] === to[same]) same += 1;
  const length = LENGTHS.find(size => size < from.length && size <= same);
  return length ? from.slice(0, length) : null;
}

/** As short as possible: only what differs from the label before. */
function label(piece, before) {
  const [date, time] = piece.split('T'), [year, month, day] = date.split('-');
  const name = MONTHS[month - 1]?.slice(0, 3), old = before?.startsWith(year) && (day || time);
  if (time && before?.startsWith(date)) return hours(time);
  const words = [day && Number(day), name, !old && year.padEnd(4, '0')].filter(Boolean).join(' ');
  return time ? `${words}, ${hours(time)}` : words;
}

/** Black and white alternate for the longest pieces of time that still give the rule five parts. Half a day has two of them. */
function partsOf(unit, pieces) {
  const key = (at, length) => (length === 12 ? `${at.slice(0, 11)}${Math.floor(at.slice(11, 13) / 6)}` : at.slice(0, length));
  for (const length of PARTS[unit]) {
    const parts = [];
    pieces.forEach(({ at }, place) => {
      if (place && key(at, length) === key(pieces[place - 1].at, length)) parts.at(-1).span += 1;
      else parts.push({ at, span: 1 });
    });
    if (parts.length > 4 || length === PARTS[unit].at(-1)) return parts;
  }
}

let everything = false, asked = '', told = null, anchor = null, turn = 0;

/** The dates under the rule. One that has no room is left out. */
function dates(parts, total) {
  ruler.font = `14px ${getComputedStyle(node).fontFamily}`;
  const width = node.clientWidth, shown = [];
  let at = 0, free = 0, before = null;
  for (const { at: name, span } of parts) {
    const text = label(name, before), place = at / total * width, size = ruler.measureText(text).width;
    at += span;
    if (place < free || place + size > width) continue;
    shown.push(make('span', { vars: { at: `${place}px` } }, text));
    free = place + size + 20;
    before = name;
  }
  return shown;
}

function drawBars() {
  const { unit, pieces, earlier, later } = told;
  node.hidden = !pieces.length;
  if (!pieces.length) return;
  const highest = Math.max(...pieces.map(piece => piece.count), 1);
  const parts = partsOf(unit, pieces);
  const reading = make('span', { class: 'reading', hidden: true });
  const words = ({ at, count: number, worst }) => `${rangeInWords(at, at)}: ${number ? count(number, 'event') : 'no event'}${worst ? `, ${worst} finding` : ''}`;
  const bars = make('div', { class: 'bars', role: 'toolbar', 'aria-label': 'Events over time. Shift and an arrow key choose a longer stretch' });
  const show = place => {
    [...bars.children].forEach((bar, number) => bar.classList.toggle('near', anchor === null ? number === place : place !== null && number >= Math.min(anchor, place) && number <= Math.max(anchor, place)));
    reading.hidden = place === null;
    if (place === null) return;
    const other = anchor ?? place;
    reading.textContent = other === place ? words(pieces[place]) : rangeInWords(pieces[Math.min(other, place)].at, pieces[Math.max(other, place)].at);
    const half = reading.offsetWidth / 2;
    reading.style.setProperty('--at', `${Math.max(half, Math.min(node.clientWidth - half, (place + .5) / pieces.length * node.clientWidth))}px`);
  };
  const choose = place => {
    const other = anchor ?? place;
    anchor = null;
    move({ tab: here.tab === 'findings' ? 'findings' : 'timeline', q: '', from: pieces[Math.min(other, place)].at, to: pieces[Math.max(other, place)].at });
  };
  const bar = (piece, place) => {
    const filled = piece.count > 0 || piece.worst;
    return make(filled ? 'button' : 'span', { type: filled && 'button', tabIndex: filled && -1, 'aria-label': filled && words(piece), data: { place, ...(piece.worst ? { worst: piece.worst } : {}) }, onclick: event => filled && event.detail === 0 && choose(place) },
      make('i', { vars: { share: piece.count ? Math.max(.08, Math.sqrt(piece.count / highest)) : 0 } }));
  };
  bars.append(...pieces.map(bar));
  const stops = [...bars.querySelectorAll('button')];
  if (stops.length) stops[0].tabIndex = 0;
  const under = event => Math.max(0, Math.min(pieces.length - 1, Math.floor((event.clientX - bars.getBoundingClientRect().left) / bars.clientWidth * pieces.length)));
  bars.addEventListener('pointerdown', event => {
    if (event.button) return;
    anchor = under(event);
    bars.setPointerCapture(event.pointerId);
    show(anchor);
  });
  bars.addEventListener('pointermove', event => show(under(event)));
  bars.addEventListener('pointerup', event => {
    if (anchor === null) return;
    const place = under(event);
    if (anchor === place && !pieces[place].count && !pieces[place].worst) anchor = null;
    else choose(place);
  });
  bars.addEventListener('pointercancel', () => { anchor = null; show(null); });
  bars.addEventListener('pointerleave', () => { if (anchor === null) show(null); });
  bars.addEventListener('focusin', ({ target }) => {
    stops.forEach(stop => { stop.tabIndex = stop === target ? 0 : -1; });
    if (target.matches(':focus-visible')) show(Number(target.dataset.place));
  });
  bars.addEventListener('focusout', () => { anchor = null; show(null); });
  bars.addEventListener('keydown', event => {
    const place = stops.indexOf(event.target);
    const next = { ArrowRight: place + 1, ArrowLeft: place - 1, Home: 0, End: stops.length - 1 }[event.key];
    if (next === undefined || !stops[next]) return;
    event.preventDefault();
    const start = event.shiftKey ? anchor ?? Number(event.target.dataset.place) : null;
    stops[next].focus();
    anchor = start;
    show(Number(stops[next].dataset.place));
  });
  const link = (text, key, work) => make('button', { type: 'button', class: 'link', data: { key }, onclick: work }, text);
  const focused = document.activeElement?.closest?.('.bars') ? document.activeElement.dataset.place : null, stood = node.contains(document.activeElement);
  fill(node, bars, make('div', { class: 'rule', 'aria-hidden': 'true' }, parts.map(({ span }) => make('i', { vars: { span } }))),
    make('div', { class: 'dates', 'aria-hidden': 'true' }, dates(parts, pieces.length), reading),
    make('div', { class: 'beyond' }, make('span', {}, earlier > 0 && `${count(earlier, 'event')} earlier`),
      make('div', { class: 'buttons' }, here.from ? [link('Zoom out', 'zoom', () => { const piece = wider(here.from, here.to); move({ from: piece, to: piece }); }), link('Show all times', 'times', () => move({ from: null, to: null }))]
        : (everything || earlier + later > 0) && link(everything ? 'Show the time around the findings' : 'Show every event', 'every', () => { everything = !everything; draw(); })),
      make('span', {}, later > 0 && `${count(later, 'event')} later`)));
  if (focused !== null) (stops.find(stop => stop.dataset.place === focused) ?? stops[0])?.focus({ preventScroll: true });
  else if (stood && !node.contains(document.activeElement)) (node.querySelector('.beyond button') ?? stops[0])?.focus({ preventScroll: true });
}

/** `fresh` asks the server even when the address has not changed since the last time. */
export async function draw(fresh = false) {
  const pieces = Math.max(24, Math.min(150, Math.round((node.clientWidth || node.parentElement.clientWidth) / 8)));
  const wish = query({ everything, most: pieces });
  if (!fresh && wish === asked) return;
  const mine = turn += 1;
  const answer = await ask(`/scale${wish}`);
  if (mine !== turn) return;
  asked = wish;
  told = answer;
  node.removeAttribute('aria-busy');
  drawBars();
}

let wide = node.clientWidth, waiting = null;
new ResizeObserver(() => {
  if (!told || Math.abs(node.clientWidth - wide) < 8) return;
  wide = node.clientWidth;
  clearTimeout(waiting);
  waiting = setTimeout(() => draw().then(() => told.pieces.length && drawBars()).catch(() => {}), 150);
}).observe(node);
