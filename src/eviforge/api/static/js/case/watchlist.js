import { busy, fill, make, markers, mayEdit, nothing, onSubmit, say } from '../base.js';
import { ask, look } from './here.js';
import { value } from './links.js';

export async function show(stage, changed) {
  const [items, matches] = await Promise.all([ask('/iocs/'), ask('/iocs/matches')]);
  const places = item => [...new Set(matches.filter(({ ioc_id }) => ioc_id === item.id).map(({ number }) => number))].filter(Boolean).sort((a, b) => a - b);
  const form = make('form', { class: 'inline' },
    make('label', {}, 'Address, domain, account or hash', make('input', { name: 'value', id: 'watched', required: true, minLength: 3, maxLength: 1024, autocomplete: 'off', autocapitalize: 'none', spellcheck: false })),
    make('label', {}, 'Where do you know it from?', make('input', { name: 'tags', maxLength: 2000, autocomplete: 'off' })),
    make('button', { class: 'main' }, 'Watch it'));
  const remove = item => make('button', { type: 'button', class: 'small', 'aria-label': `Remove ${item.value}`, onclick: ({ currentTarget }) => busy(currentTarget, async () => { await ask(`/iocs/${item.id}`, { method: 'DELETE' }); say('The value is off the watchlist'); await changed(); }) }, 'Remove');
  const found = item => (places(item).length ? markers(places(item), look) : make('span', { class: 'soft' }, 'nowhere so far'));
  fill(stage, mayEdit && form, make('p', { class: 'wrong', role: 'alert' }), items.length
    ? make('table', { class: 'stack' }, make('thead', {}, make('tr', {}, ['Value', 'Known from', 'Found in', ''].map(text => make('th', {}, text)))),
      make('tbody', {}, items.map(item => make('tr', {}, make('td', {}, value(item.value)), make('td', {}, item.tags), make('td', { data: { name: 'Found in' } }, found(item)), make('td', { class: 'act' }, mayEdit && remove(item))))))
    : nothing('Nothing to watch for', mayEdit ? 'Write down what you already know, such as the address of the attacker. When it turns up in any exhibit, now or later, you get a finding.' : 'Nobody has put an address, a domain, an account or a hash on the watchlist.'));
  if (mayEdit) onSubmit(form, async ({ value: text, tags }) => {
    await ask('/iocs/', { method: 'POST', json: { value: text, tags: tags || null } });
    say('The value is on the watchlist');
    form.reset();
    document.getElementById('watched').focus();
    await changed();
  });
}
