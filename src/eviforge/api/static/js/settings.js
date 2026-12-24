import { api, base, busy, fill, find, make, onSubmit, openWindow, say } from './base.js';

const ROLES = { analyst: 'work on cases', viewer: 'read only', admin: 'do everything' };
const MB = 1024 * 1024;

function passwordWindow(person) {
  const form = make('form', { class: 'sheet dialog', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'New password' },
    make('h2', {}, `New password for ${person.username}`), make('label', {}, 'Password', make('input', { name: 'password', type: 'password', required: true, minLength: 12, autocomplete: 'new-password' }), make('small', {}, 'At least 12 characters')),
    make('p', { class: 'wrong', role: 'alert' }), make('div', { class: 'buttons' }, make('button', { class: 'main' }, 'Set the password'), make('button', { type: 'button', class: 'quiet', 'data-close': true }, 'Cancel')));
  const close = openWindow(form);
  onSubmit(form, async json => { await api(`/admin/users/${person.id}/reset-password`, { method: 'POST', json }); close(); say(`${person.username} has a new password`); });
}

async function drawPeople() {
  const people = await api('/admin/users');
  const change = (person, json) => busy(null, () => api(`/admin/users/${person.id}`, { method: 'PATCH', json })).finally(() => busy(null, drawPeople));
  fill(find('people').tBodies[0], people.map(person => make('tr', {}, make('td', {}, person.username),
    make('td', {}, make('select', { 'aria-label': `What ${person.username} may do`, onchange: ({ target }) => change(person, { role: target.value }) }, Object.entries(ROLES).map(([value, text]) => make('option', { value, selected: value === person.role }, text)))),
    make('td', {}, make('select', { 'aria-label': `Account of ${person.username}`, onchange: ({ target }) => change(person, { is_active: target.value === 'on' }) }, make('option', { value: 'on', selected: person.is_active }, 'active'), make('option', { value: 'off', selected: !person.is_active }, 'locked'))),
    make('td', {}, make('button', { type: 'button', class: 'quiet', onclick: () => passwordWindow(person) }, 'New password')))));
  find('people').removeAttribute('aria-busy');
}

const limits = find('limits');
onSubmit(find('addPerson'), async (json, form) => { await api('/admin/users', { method: 'POST', json }); form.reset(); await drawPeople(); });
onSubmit(limits, async values => {
  await api('/admin/settings', { method: 'PATCH', json: { values: Object.fromEntries(Object.entries(values).map(([name, size]) => [name, size ? Math.round(size * MB) : null])) } });
  say('Limits saved');
});

busy(null, drawPeople);
busy(null, async () => {
  const { values } = await api('/admin/settings');
  for (const [name, size] of Object.entries(values)) limits.elements[name].value = size ? size / MB : '';
});
busy(null, async () => {
  const { tools, forensic_modules } = await (await fetch(`${base}/web/admin/tools-data`)).json();
  fill(find('modules').tBodies[0], forensic_modules.map(({ name, description }) => make('tr', {}, make('td', {}, name), make('td', {}, description))));
  const here = tools.filter(({ enabled }) => enabled);
  fill(find('secondOpinions'), here.length ? here.map(({ name, version }) => make('li', {}, make('strong', {}, name), make('small', {}, version))) : make('li', { class: 'soft' }, 'None. Good ones to have: Sleuth Kit, Wireshark, ExifTool, Volatility.'));
});
