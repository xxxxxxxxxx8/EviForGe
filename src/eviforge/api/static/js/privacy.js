import { api, base, busy, fill, find, make, mayEdit, onSubmit, say } from './base.js';

const STATES = { draft: 'Not sent yet', submitted: 'Sent', in_review: 'They are looking at it', completed: 'Done', failed: 'Refused' };
const KINDS = { remove_my_photos: 'Take down photos', privacy_request: 'Delete personal data', breach_check: 'Check for a leak' };
const pick = find('case');
const list = find('requests');

const path = (more = '') => `/cases/${pick.value}/osint/actions${more}`;

function request(item) {
  const change = json => busy(null, async () => { Object.assign(item, await api(path(`/${item.id}`), { method: 'PATCH', json })); say('Saved'); });
  const field = (name, words) => make('label', {}, words, make('input', { value: item[name] ?? '', disabled: !mayEdit, onchange: ({ target }) => change({ [name]: target.value }) }));
  const attach = make('input', { type: 'file', onchange: ({ target }) => busy(null, async () => {
    const body = new FormData();
    body.append('file', target.files[0]);
    const { filename } = await api(path(`/${item.id}/attachments`), { method: 'POST', body });
    target.value = '';
    say(`${filename} is stored with the case`);
  }) });
  return make('li', { class: 'finding' }, make('span'), make('div', {},
    make('h3', {}, `${item.provider}: ${KINDS[item.action_type] ?? item.action_type}`), make('p', { class: 'soft' }, [item.target_label, `written down ${item.created_at.slice(0, 10)}`].filter(Boolean).join(', ')),
    make('div', { class: 'inline' }, field('tracking_url', 'Link to their answer'), field('notes', 'Note'), make('label', { data: { edit: '' } }, 'Attach a file', attach))),
  make('select', { 'aria-label': 'State', disabled: !mayEdit, onchange: ({ target }) => change({ status: target.value }) }, Object.entries(STATES).map(([value, text]) => make('option', { value, selected: value === item.status }, text))));
}

async function draw() {
  if (!pick.value) return fill(list, make('div', { class: 'nothing' }, make('h2', {}, 'No case yet'), make('p', {}, 'Requests belong to a case. ', make('a', { href: `${base}/web` }, 'Open one first'), '.')));
  const items = await api(path());
  fill(list, items.length ? make('ol', { class: 'findings' }, items.map(request)) : make('div', { class: 'nothing' }, make('h2', {}, 'No requests yet'), make('p', {}, 'Write down the first one on this page, and note every answer. Dates and files count when you have to prove that you asked.')));
}

onSubmit(find('add'), async (json, form) => {
  await api(path(), { method: 'POST', json });
  form.reset();
  await draw();
});
pick.onchange = () => { history.replaceState(null, '', `?case=${pick.value}`); busy(null, draw); };

busy(null, async () => {
  const cases = await api('/cases');
  const wanted = new URLSearchParams(location.search).get('case');
  fill(pick, cases.map(({ id, name }) => make('option', { value: id, selected: id === wanted }, name)));
  find('add').hidden = !cases.length;
  await draw();
  const reply = await fetch(`${base}/web/osint/tools-data`);
  if (!reply.ok) return;
  const { resources, active_services } = await reply.json();
  fill(find('help'), make('h2', {}, 'Good to know'), [...active_services, ...resources].map(({ name, url, category }) => make('p', {}, make('a', { href: url, target: '_blank', rel: 'noopener noreferrer' }, name), make('small', {}, category === 'photo_removal' ? 'The removal service that is set up here' : category))));
});
