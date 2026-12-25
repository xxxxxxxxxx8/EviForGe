import { LEVELS, busy, capital, clock, count, find, fill, formWindow, level, make, marker, mayEdit, nothing, say } from '../base.js';
import { ask, chosen, failures, forget, here, inside, know, look, move } from './here.js';

const STEP = 50;
const SHOWN = { kept: 'All but the dismissed', open: 'Not judged yet', confirmed: 'Confirmed', dismissed: 'Dismissed' };
const fits = { kept: ({ status }) => status !== 'dismissed', open: ({ status }) => status === 'open', confirmed: ({ status }) => status === 'confirmed', dismissed: ({ status }) => status === 'dismissed' };
const folded = new Set();
let shown = 'kept';

const patch = (item, json) => ask(`/findings/${item.id}`, { method: 'PATCH', json });

/** All findings that belong to what the page is about: the chosen exhibit and the chosen time. */
export async function current() {
  const { findings } = await know('/findings');
  return findings.filter(({ time, number }) => inside(time) && (!here.exhibit || number === here.exhibit));
}

function where({ time, place, module, author, status }) {
  return make('p', { class: 'where' },
    status === 'confirmed' && make('span', { class: 'confirmed-mark' }, 'Confirmed'),
    time && make('button', { type: 'button', class: 'link when', title: 'Show this moment on the timeline', onclick: () => move({ tab: 'timeline', q: '', from: time.slice(0, 16), to: time.slice(0, 16) }) }, clock(time)),
    place && make('code', {}, place),
    make('span', {}, author ? `Added by ${author}` : `Found by ${module}`));
}

function noteWindow(item, done) {
  formWindow({
    title: 'Note', action: 'Save the note',
    inside: [make('p', { class: 'soft' }, item.title), make('label', {}, 'What you know about it', make('textarea', { name: 'note', rows: 5, maxLength: 20000 }, item.note ?? ''))],
    save: async ({ note }) => { Object.assign(item, await patch(item, { note })); done(); },
  });
}

/** One finding. `judged` hears about every change, and decides whether the finding still belongs into the list. */
function row(item, judged) {
  const node = make('li', { tabIndex: -1, data: { id: item.id } });
  const name = `finding-${item.id}`;
  const judge = status => ({ currentTarget }) => busy(currentTarget, async () => {
    const before = item.status;
    Object.assign(item, await patch(item, { status }));
    draw();
    judged(item, node, async () => { Object.assign(item, await patch(item, { status: before })); draw(); });
  });
  const button = (text, key, onclick) => make('button', { type: 'button', class: 'small', 'aria-describedby': name, data: { key }, onclick }, text);
  const draw = () => {
    node.className = `finding ${item.status}`;
    fill(node, marker(item.number, look) ?? make('span'),
      make('div', {}, make('h3', { id: name }, item.title), item.why && make('p', { class: 'why' }, item.why), where(item), item.note && make('p', { class: 'remark', dir: 'auto' }, item.note)),
      mayEdit && make('div', { class: 'buttons' },
        item.status === 'open' ? [button('Confirm', 'confirm', judge('confirmed')), button('Dismiss', 'dismiss', judge('dismissed'))] : button('Open again', 'open', judge('open')),
        button(item.note ? 'Change the note' : 'Note', 'note', () => noteWindow(item, draw))));
  };
  draw();
  return node;
}

function addWindow(reload) {
  formWindow({
    title: 'Add a finding', action: 'Add the finding',
    inside: [make('p', { class: 'soft' }, chosen() ? `It will belong to exhibit ${here.exhibit}.` : 'It will belong to the whole case. Choose an exhibit first if it comes from one file.'),
      make('label', {}, 'What did you find?', make('input', { name: 'title', required: true, maxLength: 500, autocomplete: 'off' })),
      make('label', {}, 'Why does it matter?', make('textarea', { name: 'why', rows: 4, maxLength: 20000 })),
      make('label', {}, 'How serious is it?', make('select', { name: 'severity' }, LEVELS.map(name => make('option', { value: name, selected: name === 'medium' }, capital(name))))),
      make('label', {}, 'When did it happen, in UTC? ', make('input', { name: 'time', type: 'datetime-local', step: 1 }), make('small', {}, 'Leave this empty if nobody knows'))],
    save: async ({ title, why, severity, time }) => {
      await ask('/findings', { method: 'POST', json: { title, why, severity, evidence_id: chosen()?.id, time: time ? `${time}Z` : null } });
      say('The finding is in the list');
      await reload();
    },
  });
}

function group(name, items, judged) {
  const list = make('ol', { class: 'findings' });
  const more = make('button', { type: 'button', class: 'small', onclick: () => { const first = list.children.length; grow(); list.children[first].focus(); } });
  const grow = () => {
    list.append(...items.slice(list.children.length, list.children.length + STEP).map(item => row(item, judged)));
    const rest = items.length - list.children.length;
    more.hidden = rest < 1;
    more.textContent = `Show ${Math.min(STEP, rest)} more of ${rest}`;
  };
  grow();
  const number = make('span', {}, items.length.toLocaleString('en'));
  const node = make('details', { class: 'group', open: !folded.has(name), ontoggle: () => (node.open ? folded.delete(name) : folded.add(name)) }, make('summary', {}, level(name), make('h2', {}, capital(name)), number), list, more);
  /** One finding less, without drawing the others again. */
  node.lose = item => {
    items.splice(items.indexOf(item), 1);
    number.textContent = items.length.toLocaleString('en');
    if (!list.children.length && items.length) grow();
    node.hidden = !items.length;
  };
  return node;
}

export async function show(stage, changed) {
  const [all, failed] = [await current(), (await failures()).filter(({ evidence_id }) => !here.exhibit || evidence_id === chosen()?.id)];
  const groups = make('div'), pick = make('select', { id: 'shown', 'aria-label': 'Which findings', data: { key: 'shown' }, onchange: ({ target }) => { shown = target.value; draw(); } });
  const names = () => fill(pick, Object.entries(SHOWN).map(([value, text]) => make('option', { value, selected: value === shown }, `${text} (${all.filter(fits[value]).length})`)));
  const nextTo = node => node.nextElementSibling ?? node.previousElementSibling ?? node.closest('.group')?.nextElementSibling?.querySelector('.finding') ?? find('panel');
  const judged = (item, node, back) => {
    forget();
    names();
    changed('itself');
    if (fits[shown](item)) return;
    const part = node.closest('.group'), next = nextTo(node), stood = node.contains(document.activeElement);
    node.remove();
    part.lose(item);
    if (stood) (next.querySelector?.('.buttons button') ?? next).focus({ preventScroll: next === find('panel') });
    if (!all.some(fits[shown])) draw();
    say(`${{ confirmed: 'Confirmed', dismissed: 'Dismissed', open: 'Open again' }[item.status]}: ${item.title}`, { action: make('button', { type: 'button', onclick: ({ currentTarget }) => busy(currentTarget, async () => {
      await back();
      currentTarget.closest('.message').remove();
      names();
      draw();
      groups.querySelector(`[data-id="${item.id}"]`)?.focus();
      forget();
      changed('itself');
    }) }, 'Undo') });
  };
  const draw = () => {
    const kept = all.filter(fits[shown]);
    fill(groups, kept.length ? LEVELS.map(name => [name, kept.filter(({ severity }) => severity === name)]).filter(([, items]) => items.length).map(([name, items]) => group(name, items, judged)) : empty());
  };
  const empty = () => {
    if (all.length) return nothing(shown === 'open' ? 'Everything is judged' : 'None of these', shown === 'open' ? 'You have confirmed or dismissed every finding here.' : 'The list above shows how many there are of each kind.');
    if (here.from) return nothing('No finding in this time', 'Events without a finding stand on the timeline.', make('button', { type: 'button', onclick: () => move({ tab: 'timeline' }) }, 'Open the timeline'));
    if (here.exhibits.some(item => item.running && (!here.exhibit || item.number === here.exhibit))) return nothing('Nothing found so far', 'The modules are still at work. What they find shows up here by itself.');
    if (failed.length) return nothing('Not everything could be examined', `${count(failed.length, 'module')} did not finish, so an empty list says little here. ${here.exhibit ? 'The card of the exhibit' : 'The card of the case'} says which.`);
    if (here.exhibits.some(item => item.examined && (!here.exhibit || item.number === here.exhibit))) return nothing('Nothing suspicious', 'No rule found anything here. That is no proof that nothing happened, so look at the timeline and the files too.');
    if (!here.exhibits.length) return nothing('No evidence yet', mayEdit ? 'Drop files anywhere on this page: a disk image, a mail, a log, a capture, a registry hive. EviForge examines them at once.' : 'Nobody has added a file to this case.');
    return nothing('Not examined yet', mayEdit ? 'Examine the evidence, and what EviForge finds shows up here.' : 'Nobody has examined the evidence yet.');
  };
  names();
  fill(stage, (all.length > 0 || mayEdit) && make('div', { class: 'bar' }, all.length > 0 && pick, mayEdit && make('button', { type: 'button', class: 'small right', data: { key: 'add' }, onclick: () => addWindow(changed) }, 'Add a finding')), groups);
  draw();
}

/** Keys for whoever has hundreds of findings to go through. */
export function key(name) {
  const rows = [...find('panel').querySelectorAll('.group[open] > .findings > .finding')].filter(node => node.offsetParent);
  const at = rows.indexOf(document.activeElement?.closest('.finding'));
  if (name === 'j' || name === 'k') rows[at < 0 ? 0 : Math.max(0, Math.min(rows.length - 1, at + (name === 'j' ? 1 : -1)))]?.focus();
  else if (at >= 0) rows[at].querySelector(`[data-key="${{ c: 'confirm', d: 'dismiss', n: 'note', o: 'open' }[name]}"]`)?.click();
}
