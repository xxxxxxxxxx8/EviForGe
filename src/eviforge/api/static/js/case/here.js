import { api, find } from '../base.js';

export const id = find('case').dataset.id;
export const TABS = ['findings', 'timeline', 'links', 'files', 'watchlist', 'custody'];

/** What the page shows right now. It also stands in the address, so a view can be bookmarked and the back button works. */
export const here = { tab: 'findings', exhibit: null, from: null, to: null, q: '', exhibits: [] };

export const ask = (path, options) => api(`/cases/${id}${path}`, options);
export const chosen = () => here.exhibits.find(({ number }) => number === here.exhibit);

export function query(more = {}) {
  const words = Object.entries({ evidence_id: chosen()?.id, start: here.from, end: here.to, ...more }).filter(([, value]) => value);
  return words.length ? `?${new URLSearchParams(words)}` : '';
}

export const inside = time => !here.from || (time && time.slice(0, here.from.length) >= here.from && time.slice(0, here.to.length) <= here.to);

export function readAddress() {
  const words = new URLSearchParams(location.hash.slice(1));
  Object.assign(here, {
    tab: TABS.includes(words.get('tab')) ? words.get('tab') : 'findings',
    exhibit: Number(words.get('exhibit')) || null,
    from: words.get('from'),
    to: words.get('to') ?? words.get('from'),
    q: words.get('q') ?? '',
  });
}

export function move(changes) {
  const { tab, exhibit, from, to, q } = { ...here, ...changes };
  const words = Object.entries({ tab, exhibit, from, to, q }).filter(([, value]) => value);
  location.hash = new URLSearchParams(words).toString();
}
