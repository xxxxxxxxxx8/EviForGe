import { busy, fill, make, markers, mayEdit, nothing, say } from '../base.js';
import { ask, here, know, look, move } from './here.js';

const KINDS = { ip: 'Address', url: 'Link', domain: 'Domain', email: 'Mail address', sha256: 'Hash, SHA-256', sha1: 'Hash, SHA-1', md5: 'Hash, MD5', text: 'Text' };
export const kindInWords = kind => KINDS[kind] ?? kind.replaceAll('_', ' ').replace(/^./, letter => letter.toUpperCase());

/** A value from the evidence. A click searches the whole case for it. */
export const value = text => make('button', { type: 'button', class: 'link', title: 'Search the case for this', onclick: () => move({ q: text }) }, make('code', {}, text));

export async function show(stage, changed) {
  const [threads, watched] = await Promise.all([know('/threads'), ask('/iocs/')]);
  const known = new Set(watched.map(item => item.value.toLowerCase()));
  const shown = threads.filter(({ numbers }) => !here.exhibit || numbers.includes(here.exhibit));
  const watch = text => make('button', { type: 'button', class: 'small', 'aria-label': `Watch ${text}`, onclick: ({ currentTarget }) => busy(currentTarget, async () => {
    await ask('/iocs/', { method: 'POST', json: { value: text } });
    say('The value is on the watchlist now');
    const told = make('span', { class: 'soft', tabIndex: -1 }, 'Watched');
    currentTarget.replaceWith(told);
    told.focus({ preventScroll: true });
    await changed('itself');
  }) }, 'Watch');
  if (!shown.length) return fill(stage, nothing('No connections yet', here.exhibit ? `Exhibit ${here.exhibit} shares no address, domain, account or hash with another one.` : 'When the same address, domain, account or hash turns up in two exhibits, it stands here.'));
  fill(stage, make('p', { class: 'bar' }, 'These values turn up in more than one exhibit, so they tie the evidence together.'),
    make('table', { class: 'stack' }, make('thead', {}, make('tr', {}, ['Value', 'Kind', 'Exhibits', ''].map(text => make('th', {}, text)))),
      make('tbody', {}, shown.map(item => make('tr', {}, make('td', {}, value(item.value)), make('td', { class: 'soft' }, kindInWords(item.type)), make('td', {}, markers(item.numbers, look)),
        make('td', { class: 'act' }, known.has(item.value.toLowerCase()) ? make('span', { class: 'soft' }, 'Watched') : mayEdit && watch(item.value)))))));
}
