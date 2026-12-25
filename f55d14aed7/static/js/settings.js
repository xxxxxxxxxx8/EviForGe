import { api, base, busy, fill, find, formWindow, make, onSubmit, readOn, say, trouble } from './base.js';

const ROLES = { analyst: 'Work on cases', viewer: 'Only read', admin: 'Do everything' };
const ABOUT = { analyst: 'open cases, add evidence, judge findings', viewer: 'look at cases and reports', admin: 'also delete cases and manage people' };
const MB = 1024 * 1024;

const role = chosen => make('label', {}, 'This person may', make('select', { name: 'role' }, Object.entries(ROLES).map(([value, text]) => make('option', { value, selected: value === chosen }, `${text}: ${ABOUT[value]}`))));
const password = (words, required) => make('label', {}, words, make('input', { name: 'password', type: 'password', required, minLength: 12, autocomplete: 'new-password' }), make('small', {}, required ? 'At least 12 characters' : 'At least 12 characters. Leave this empty to keep the old one.'));

function changeWindow(person) {
  formWindow({
    title: person.username, action: 'Save',
    inside: [role(person.role), make('label', { class: 'tick' }, make('input', { type: 'checkbox', name: 'locked', checked: !person.is_active }), make('span', {}, 'Lock this account', make('small', {}, 'Nobody can sign in with it until it is unlocked'))), password('New password', false)],
    save: async ({ role: chosen, locked, password: fresh }) => {
      await api(`/admin/users/${person.id}`, { method: 'PATCH', json: { role: chosen, is_active: !locked } });
      if (fresh) await api(`/admin/users/${person.id}/reset-password`, { method: 'POST', json: { password: fresh } });
      say(fresh ? `Saved. ${person.username} has a new password.` : 'Saved');
      await drawPeople();
    },
  });
}

async function drawPeople() {
  const body = find('people').tBodies[0];
  try {
    const people = (await api('/admin/users')).sort((a, b) => a.username.localeCompare(b.username));
    fill(body, people.map(person => make('tr', {}, make('td', {}, make('strong', {}, person.username)), make('td', {}, ROLES[person.role]), make('td', { class: person.is_active ? 'soft' : null }, person.is_active ? 'Active' : 'Locked'),
      make('td', { class: 'act' }, make('button', { type: 'button', class: 'small', data: { key: person.id }, 'aria-label': `Change ${person.username}`, onclick: () => changeWindow(person) }, 'Change')))));
  } catch (error) {
    fill(body, make('tr', {}, make('td', { colSpan: 4 }, trouble(error, drawPeople))));
  }
}

find('addPerson').onclick = () => formWindow({
  title: 'Add a person', action: 'Add the person',
  inside: [make('label', {}, 'Name', make('input', { name: 'username', required: true, minLength: 3, maxLength: 50, pattern: '[a-zA-Z0-9][a-zA-Z0-9._\\-]+[a-zA-Z0-9]', title: 'Letters, digits, dots, hyphens and underscores', autocomplete: 'off', autocapitalize: 'none', spellcheck: false }), make('small', {}, 'Letters, digits, dots, hyphens and underscores')), password('Password', true), role('analyst')],
  save: async json => { await api('/admin/users', { method: 'POST', json }); say(`${json.username} can sign in now`); await drawPeople(); },
});

const limits = find('limits');
onSubmit(limits, async values => {
  await api('/admin/settings', { method: 'PATCH', json: { values: Object.fromEntries(Object.entries(values).map(([name, size]) => [name, size ? Math.round(size * MB) : null])) } });
  say('The limits are saved');
});
if (find('moreAudit')) find('moreAudit').onclick = ({ currentTarget }) => {
  const rows = [...find('audit').querySelectorAll('tr[hidden]')];
  rows.forEach(row => { row.hidden = false; });
  currentTarget.parentElement.remove();
  readOn(rows[0]);
};

drawPeople();
busy(null, async () => {
  const { values } = await api('/admin/settings');
  for (const [name, size] of Object.entries(values)) limits.elements[name].value = size ? size / MB : '';
});
busy(null, async () => {
  const { tools, forensic_modules } = await (await fetch(`${base}/web/admin/tools-data`)).json();
  fill(find('modules').tBodies[0], forensic_modules.map(({ name, description }) => make('tr', {}, make('td', {}, make('strong', {}, name)), make('td', {}, description))));
  const here = tools.filter(({ enabled }) => enabled);
  fill(find('secondOpinions'), here.length ? here.map(({ name, version }) => make('li', {}, make('strong', {}, name), make('small', {}, version))) : make('li', { class: 'soft' }, 'None. Good ones to have: Sleuth Kit, Wireshark, ExifTool, Volatility.'));
});
