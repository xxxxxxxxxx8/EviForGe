import { api, base, busy, clock, count, fill, find, formWindow, make, mayEdit, named, nothing, say, trouble } from './base.js';

const STATES = { draft: 'Not sent yet', submitted: 'Sent', in_review: 'They are looking at it', completed: 'Done', failed: 'Refused' };
const KINDS = { remove_my_photos: 'Take down photos', privacy_request: 'Delete personal data', breach_check: 'Check for a leak', other: 'Something else' };
const pick = find('case'), list = find('requests');
let cases = [];

const path = (more = '') => `/cases/${pick.value}/osint/actions${more}`;
const chosen = () => cases.find(({ id }) => id === pick.value);
const mayChange = () => mayEdit && !chosen()?.closed_at;

function changeWindow(item) {
  formWindow({
    title: `Request to ${item.provider}`, action: 'Save',
    inside: [make('label', {}, 'About', make('input', { name: 'target_label', value: item.target_label ?? '', maxLength: 200, autocomplete: 'off' }), make('small', {}, 'An address, a profile, an account')),
      make('label', {}, 'Link to their answer', make('input', { name: 'tracking_url', value: item.tracking_url ?? '', autocomplete: 'off' })),
      make('label', {}, 'Note', make('textarea', { name: 'notes', rows: 4 }, item.notes ?? '')),
      make('label', {}, 'Attach a file', make('input', { name: 'file', type: 'file' }), make('small', {}, 'Their answer, or a picture of it. It is stored with the files of the case.'))],
    save: async ({ file, ...json }) => {
      await api(path(`/${item.id}`), { method: 'PATCH', json });
      if (file.size) {
        const body = new FormData();
        body.append('file', file);
        await api(path(`/${item.id}/attachments`), { method: 'POST', body });
      }
      say(file.size ? 'Saved, and the file is stored with the case' : 'Saved');
      await draw();
    },
  });
}

function request(item) {
  const state = make('select', { 'aria-label': `State of the request to ${item.provider}`, data: { key: `state-${item.id}` }, onchange: ({ target }) => busy(target, async () => { await api(path(`/${item.id}`), { method: 'PATCH', json: { status: target.value } }); say(`${item.provider}: ${STATES[target.value]}`); }) },
    Object.entries(STATES).map(([value, text]) => make('option', { value, selected: value === item.status }, text)));
  const safe = /^https?:\/\//i.test(item.tracking_url ?? '');
  return make('li', { class: 'request' },
    make('div', {}, make('h3', {}, `${item.provider}: ${KINDS[item.action_type] ?? item.action_type}`), item.target_label && make('p', {}, named(item.target_label)), make('p', { class: 'soft' }, `Written down on ${clock(item.created_at).slice(0, 10)}`),
      item.tracking_url && make('p', {}, safe ? make('a', { href: item.tracking_url, target: '_blank', rel: 'noopener noreferrer' }, item.tracking_url) : item.tracking_url), item.notes && make('p', { class: 'remark', dir: 'auto' }, item.notes)),
    mayChange() ? state : make('span', {}, STATES[item.status]),
    mayChange() && make('div', { class: 'buttons' }, make('button', { type: 'button', class: 'small', data: { key: `change-${item.id}` }, 'aria-label': `Change the request to ${item.provider}`, onclick: () => changeWindow(item) }, 'Change or attach a file')));
}

async function draw() {
  find('add').hidden = !cases.length || !mayChange();
  if (!cases.length) return fill(list, nothing('No case yet', 'Requests belong to a case.', make('a', { class: 'button', href: `${base}/web` }, 'Go to the cases')));
  try {
    const items = await api(path());
    fill(list, items.length ? [make('p', { class: 'bar soft' }, count(items.length, 'request'), chosen().closed_at && '. The case is closed, so nothing can be changed.'), make('ol', { class: 'plain' }, items.map(request))]
      : nothing('No requests in this case', mayChange() ? 'Write down the first one, and note every answer. Dates and files count when you have to prove that you asked.' : 'Nobody has written one down.'));
  } catch (error) {
    fill(list, trouble(error, draw));
  }
}

find('add').onclick = () => formWindow({
  title: 'Write down a request', action: 'Add the request',
  inside: [make('label', {}, 'Sent to', make('input', { name: 'provider', required: true, maxLength: 100, autocomplete: 'off', list: 'known' })), make('datalist', { id: 'known' }, ['Google', 'Meta', 'FaceCheck', 'Have I Been Pwned'].map(name => make('option', { value: name }))),
    make('label', {}, 'What for', make('select', { name: 'action_type' }, Object.entries(KINDS).map(([value, text]) => make('option', { value }, text)))),
    make('label', {}, 'About', make('input', { name: 'target_label', maxLength: 200, autocomplete: 'off' }), make('small', {}, 'An address, a profile, an account')),
    make('label', {}, 'Note', make('textarea', { name: 'notes', rows: 3 }))],
  save: async json => { await api(path(), { method: 'POST', json }); say('The request is in the list'); await draw(); },
});
pick.onchange = () => { history.replaceState(null, '', `?case=${pick.value}`); draw(); };

busy(null, async () => {
  cases = await api('/cases');
  const wanted = new URLSearchParams(location.search).get('case');
  fill(pick, cases.map(({ id, name, closed_at }) => make('option', { value: id, selected: id === wanted }, closed_at ? `${name} (closed)` : name)));
  pick.parentElement.hidden = !cases.length;
  await draw();
});
busy(null, async () => {
  const reply = await fetch(`${base}/web/osint/tools-data`);
  if (!reply.ok) return;
  const { resources, active_services } = await reply.json();
  if (!resources.length && !active_services.length) return;
  fill(find('help'), make('h2', {}, 'Good to know'), make('ul', { class: 'plain' }, [...active_services, ...resources].map(({ name, url, category }) => make('li', {}, make('a', { href: url, target: '_blank', rel: 'noopener noreferrer' }, name), make('small', {}, category === 'photo_removal' ? 'The removal service that is set up here' : category)))));
  find('help').hidden = false;
});
