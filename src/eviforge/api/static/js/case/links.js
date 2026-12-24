import { busy, copy, fill, make, marker, say } from '../base.js';
import { ask, here } from './here.js';

export async function show(panel) {
  const [threads, watched] = await Promise.all([ask('/threads'), ask('/iocs/')]);
  const known = new Set(watched.map(({ value }) => value.toLowerCase()));
  const shown = threads.filter(({ numbers }) => !here.exhibit || numbers.includes(here.exhibit));
  const watch = value => make('button', { type: 'button', class: 'quiet', data: { edit: '' }, onclick: ({ currentTarget }) => busy(currentTarget, async () => {
    await ask('/iocs/', { method: 'POST', json: { value } });
    say(`${value} is on the watchlist now`);
    currentTarget.remove();
  }) }, 'Watch');
  fill(panel, shown.length
    ? [make('p', { class: 'bar' }, 'These values turn up in more than one exhibit, so they tie the evidence together.'),
      make('table', {}, make('thead', {}, make('tr', {}, ['Value', 'Kind', 'Exhibits', ''].map(text => make('th', {}, text)))),
        make('tbody', {}, shown.map(({ value, type, numbers }) => make('tr', {},
          make('td', {}, make('button', { type: 'button', class: 'hash', title: 'Copy', onclick: () => copy(value) }, value)), make('td', {}, type),
          make('td', {}, numbers.map(number => [marker(number), ' '])), make('td', {}, !known.has(value.toLowerCase()) && watch(value))))))]
    : make('div', { class: 'nothing' }, make('h2', {}, 'No connections yet'), make('p', {}, 'When the same address, domain, mail or hash turns up in two exhibits, you see it here.')));
}
