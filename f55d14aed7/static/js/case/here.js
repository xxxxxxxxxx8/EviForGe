import { api, find } from '../base.js';

export const id = find('case').dataset.id;
export const TABS = ['findings', 'timeline', 'links', 'files', 'watchlist', 'custody'];

/** What the page shows right now. It also stands in the address, so a view can be bookmarked and the back button works. */
export const here = { tab: 'findings', exhibit: null, from: null, to: null, q: '', file: null, exhibits: [], unfinished: new Set() };

export const ask = (path, options) => api(`/cases/${id}${path}`, options);

/** Several parts of the page want the same facts at the same moment. Within three seconds they share one answer. */
const facts = new Map();
export const forget = () => facts.clear();
export function know(path) {
  const { time, answer } = facts.get(path) ?? {};
  if (Date.now() - time < 3000) return answer;
  const asked = ask(path);
  facts.set(path, { time: Date.now(), answer: asked });
  asked.catch(() => facts.delete(path));
  return asked;
}

/** Modules whose latest try ended without a result. */
export async function failures() {
  const latest = new Map((await know('/jobs')).toReversed().map(job => [`${job.evidence_id} ${job.module}`, job]));
  return [...latest.values()].filter(({ status }) => status === 'FAILED');
}

export const chosen = () => here.exhibits.find(({ number }) => number === here.exhibit);
export const look = number => move({ exhibit: number });

export function query(more = {}) {
  const words = Object.entries({ evidence_id: chosen()?.id, start: here.from, end: here.to, ...more }).filter(([, value]) => value);
  return words.length ? `?${new URLSearchParams(words)}` : '';
}

export const inside = time => !here.from || Boolean(time && time.slice(0, here.from.length) >= here.from && time.slice(0, here.to.length) <= here.to);

/** 2026-03-14T02:1 means ten minutes, 2026-03 a month. Everything else in the address is a typing mistake and counts as nothing. */
const PIECE = /^\d{4}(-(0[1-9]|1[0-2])(-(0[1-9]|[12]\d|3[01])(T([01]\d|2[0-3])(:[0-5](\d(:[0-5]\d?)?)?)?)?)?)?$/;

export function readAddress() {
  const words = new URLSearchParams(location.hash.slice(1));
  const from = PIECE.test(words.get('from')) ? words.get('from') : null;
  const to = PIECE.test(words.get('to')) && words.get('to') >= (from ?? '') ? words.get('to') : from;
  Object.assign(here, { tab: TABS.includes(words.get('tab')) ? words.get('tab') : 'findings', exhibit: Number(words.get('exhibit')) || null, from, to: from && to, q: (words.get('q') ?? '').trim(), file: words.get('file') });
}

export function address(changes) {
  const { tab, exhibit, from, to, q, file } = { ...here, file: null, ...changes };
  return `#${new URLSearchParams(Object.entries({ tab, exhibit, from, to: to === from ? null : to, q, file }).filter(([, value]) => value))}`;
}

export function move(changes) {
  const next = address(changes);
  if (next === location.hash) dispatchEvent(new Event('hashchange'));
  else location.hash = next;
}

export const openFile = file => move({ tab: 'files', q: '', file });
