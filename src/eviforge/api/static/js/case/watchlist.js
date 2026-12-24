import { busy, fill, make, marker, onSubmit } from '../base.js';
import { ask } from './here.js';

export async function show(panel, reload) {
  const [items, matches] = await Promise.all([ask('/iocs/'), ask('/iocs/matches')]);
  const places = item => [...new Set(matches.filter(({ ioc_id }) => ioc_id === item.id).map(({ number }) => number))].filter(Boolean).sort((a, b) => a - b);
  const form = make('form', { class: 'inline', data: { edit: '' } },
    make('label', {}, 'Address, domain, mail or hash', make('input', { name: 'value', required: true, minLength: 3, maxLength: 1024, autocomplete: 'off', spellcheck: false })),
    make('label', {}, 'Where do you know it from?', make('input', { name: 'tags', maxLength: 2000, autocomplete: 'off' })),
    make('button', { class: 'main' }, 'Watch it'));
  const remove = item => make('button', { type: 'button', class: 'quiet', data: { edit: '' }, onclick: ({ currentTarget }) => busy(currentTarget, async () => { await ask(`/iocs/${item.id}`, { method: 'DELETE' }); reload(true); }) }, 'Remove');
  fill(panel, form, make('p', { class: 'wrong', role: 'alert' }), items.length
    ? make('table', {}, make('thead', {}, make('tr', {}, ['Value', 'Known from', 'Found in', ''].map(text => make('th', {}, text)))),
      make('tbody', {}, items.map(item => make('tr', {}, make('td', {}, make('code', {}, item.value)), make('td', {}, item.tags), make('td', {}, places(item).length ? places(item).map(number => [marker(number), ' ']) : make('span', { class: 'soft' }, 'nowhere so far')), make('td', {}, remove(item))))))
    : make('div', { class: 'nothing' }, make('h2', {}, 'Nothing to watch for'), make('p', {}, 'Write down what you already know, such as the address of the attacker. When it turns up in any exhibit, now or later, you get a finding.')));
  onSubmit(form, async ({ value, tags }) => { await ask('/iocs/', { method: 'POST', json: { value, tags: tags || null } }); reload(true); });
}
